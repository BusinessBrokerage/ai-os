// Source-only narrow W3-B evidence Boundary draft. No Main, launcher,
// service/account creation/removal, stage mutation or model dispatch.
// Only explicit archive creation/write methods mutate the fixed evidence
// namespace; never call outside a separately authorized reviewed controller.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;
using E=FixtureW3BStageEvidence;

internal sealed partial class W3BProtectedBoundaryDraft : E.Boundary, IDisposable {
    const uint ReadAttributes=0x20080,ReadData=0x80020080;
    const int Cap=16384;
    static readonly IntPtr Invalid=new IntPtr(-1);
    [StructLayout(LayoutKind.Sequential)]struct FT {public uint lo,hi;public ulong Value{get{return((ulong)hi<<32)|lo;}}}
    [StructLayout(LayoutKind.Sequential)]struct FI {public uint attrs;public FT create,access,write;public uint volume,high,low,links,indexHigh,indexLow;}
    [StructLayout(LayoutKind.Sequential)]struct SA {public int size;public IntPtr sd;public int inherit;}
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]struct ProcessEntry {
        public uint size,usage,pid;public UIntPtr heap;public uint module,threads,parentPid;public int priority;public uint flags;
        [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string executable;
    }
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool CreateDirectoryW(string path,ref SA sa);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern SafeFileHandle CreateFileSecure(string path,uint access,uint share,ref SA security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out FI i);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s,uint version,out IntPtr sd,out uint size);
    [DllImport("advapi32.dll")]static extern uint GetSecurityInfo(IntPtr h,uint type,uint flags,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr sd);
    [DllImport("advapi32.dll")]static extern uint GetSecurityDescriptorLength(IntPtr sd);
    [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool Process32FirstW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool Process32NextW(IntPtr snapshot,ref ProcessEntry entry);
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint a,bool inherit,uint pid);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool QueryFullProcessImageNameW(IntPtr h,uint flags,StringBuilder name,ref uint size);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern uint GetFileAttributesW(string path);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool WaitNamedPipeW(string name,uint timeout);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr OpenSCManagerW(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr OpenServiceW(IntPtr scm,string service,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool CloseServiceHandle(IntPtr h);
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]
    static extern uint NetUserGetInfo(string server,string user,uint level,out IntPtr buffer);
    [DllImport("netapi32.dll")]static extern uint NetApiBufferFree(IntPtr buffer);

    readonly E.Binding binding;
    StageIntentJournal stageJournal;
    readonly FixedStageHost stage;
    readonly Action requirePeerAndFreshResources;
    readonly Func<RecoveryRootDraft.VerifiedAccountArchive> accountArchive;
    readonly List<AncestorPin> ancestors=new List<AncestorPin>();
    readonly Dictionary<string,FileStream> files=new Dictionary<string,FileStream>(StringComparer.Ordinal);
    readonly Dictionary<string,string> ids=new Dictionary<string,string>(StringComparer.Ordinal);
    SafeFileHandle retainedRoot;
    string rootId;
    bool rootAttempted,observationAttempted,finalAttempted,disposed;
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static void Native(bool ok){if(!ok)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static string Hex(byte[] b){return BitConverter.ToString(b).Replace("-","").ToLowerInvariant();}
    static string ServiceSid(string run){
        byte[] d;using(SHA1 sha=SHA1.Create())d=sha.ComputeHash(Encoding.Unicode.GetBytes(("AIOSGovernorFixture-"+run).ToUpperInvariant()));
        string sid="S-1-5-80";for(int i=0;i<5;i++){int p=i*4;uint n=(uint)d[p]|((uint)d[p+1]<<8)|((uint)d[p+2]<<16)|((uint)d[p+3]<<24);sid+="-"+n.ToString(CultureInfo.InvariantCulture);}return sid;
    }
    internal W3BProtectedBoundaryDraft(E.Binding expected,FixedStageHost retainedStage,Action requireAuthenticatedPeerAndFreshResources,Func<RecoveryRootDraft.VerifiedAccountArchive> verifiedArchive){
        Check(expected!=null&&retainedStage!=null&&requireAuthenticatedPeerAndFreshResources!=null&&verifiedArchive!=null&&ServiceSid(expected.Run)==expected.BrokerSid,"exact independently derived broker SID required");
        binding=expected;stage=retainedStage;requirePeerAndFreshResources=requireAuthenticatedPeerAndFreshResources;accountArchive=verifiedArchive;
    }
    static string CommonRoot(){
        string path=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),windows=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string drive=Path.GetPathRoot(windows);
        Check(!String.IsNullOrEmpty(drive)&&path==Path.GetFullPath(path)&&String.Equals(path,Path.Combine(drive,"ProgramData"),StringComparison.OrdinalIgnoreCase),"canonical system ProgramData required");
        var disk=new DriveInfo(drive);Check(disk.DriveType==DriveType.Fixed&&disk.DriveFormat=="NTFS","fixed NTFS required");return path;
    }
    void Same(E.Binding expected){Check(!disposed&&Object.ReferenceEquals(expected,binding)&&CommonRoot()==binding.Common,"exact retained archive binding required");}
    public void RequireFreshAuthenticatedBinding(E.Binding expected){
        Same(expected);Check(Environment.GetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE")==binding.Run,"approved fixture opt-in missing");
        FixtureElevatedTelemetry.RequireCurrentHigh(binding.ClientSid);
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT();IntPtr self=GetCurrentProcess();
        Check(GetProcessId(self)==binding.ControllerPid&&GetProcessTimes(self,out c,out e,out k,out u)&&c.Value==binding.ControllerBirth,"controller identity changed");
        requirePeerAndFreshResources();Same(expected);
        Check(Environment.GetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE")==binding.Run,"approved fixture opt-in changed");
        FixtureElevatedTelemetry.RequireCurrentHigh(binding.ClientSid);
        Check(GetProcessId(self)==binding.ControllerPid&&GetProcessTimes(self,out c,out e,out k,out u)&&c.Value==binding.ControllerBirth,"controller identity changed");
    }
    static FI Inspect(SafeFileHandle h,bool directory){
        Native(!h.IsInvalid);FI i;Native(GetFileInformationByHandle(h,out i));
        Check((i.attrs&0x400)==0&&((i.attrs&0x10)!=0)==directory&&(directory||i.links==1)&&(i.indexHigh!=0||i.indexLow!=0),"direct archive identity unavailable");return i;
    }
    static string Id(FI i){return i.volume.ToString("x8",CultureInfo.InvariantCulture)+":"+(((ulong)i.indexHigh<<32)|i.indexLow).ToString("x16",CultureInfo.InvariantCulture);}
    static string Ace(GenericAce a){byte[] b=new byte[a.BinaryLength];a.GetBinaryForm(b,0);return Convert.ToBase64String(b);}
    static void Acl(SafeFileHandle h,string expected){
        IntPtr sd;uint error=GetSecurityInfo(h.DangerousGetHandle(),1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd);
        if(error!=0)throw new Win32Exception((int)error);Check(sd!=IntPtr.Zero,"archive descriptor unavailable");
        try{
            uint n=GetSecurityDescriptorLength(sd);Check(n>=20&&n<=65536,"archive descriptor length invalid");
            byte[] data=new byte[(int)n];Marshal.Copy(sd,data,0,data.Length);RawSecurityDescriptor a=new RawSecurityDescriptor(data,0),b=new RawSecurityDescriptor(expected);
            Check(a.Owner!=null&&a.Owner.Equals(b.Owner)&&(a.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0&&a.DiscretionaryAcl!=null&&a.DiscretionaryAcl.Count==b.DiscretionaryAcl.Count,"archive owner/DACL mismatch");
            var x=new List<string>();var y=new List<string>();foreach(GenericAce ace in a.DiscretionaryAcl)x.Add(Ace(ace));foreach(GenericAce ace in b.DiscretionaryAcl)y.Add(Ace(ace));
            x.Sort(StringComparer.Ordinal);y.Sort(StringComparer.Ordinal);Check(String.Join("|",x.ToArray())==String.Join("|",y.ToArray()),"exact archive ACL mismatch");
        }finally{LocalFree(sd);}
    }
    static bool TrustedOwner(string sid){return sid=="S-1-5-18"||sid=="S-1-5-32-544"||sid=="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";}
    static void TrustedAncestor(SafeFileHandle h){
        IntPtr sd;uint error=GetSecurityInfo(h.DangerousGetHandle(),1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd);
        if(error!=0)throw new Win32Exception((int)error);Check(sd!=IntPtr.Zero,"ancestor descriptor unavailable");
        try{
            uint n=GetSecurityDescriptorLength(sd);Check(n>=20&&n<=65536,"ancestor ACL size invalid");
            byte[] data=new byte[(int)n];Marshal.Copy(sd,data,0,data.Length);RawSecurityDescriptor acl=new RawSecurityDescriptor(data,0);
            Check(acl.Owner!=null&&TrustedOwner(acl.Owner.Value)&&acl.DiscretionaryAcl!=null,"untrusted ancestor owner/DACL");
            foreach(GenericAce generic in acl.DiscretionaryAcl){
                CommonAce ace=generic as CommonAce;Check(ace!=null&&!ace.IsCallback&&ace.SecurityIdentifier!=null&&(ace.AceType==AceType.AccessAllowed||ace.AceType==AceType.AccessDenied),"ambiguous ancestor ACL");
                if(ace.AceType!=AceType.AccessAllowed||(ace.AceFlags&AceFlags.InheritOnly)!=0||TrustedOwner(ace.SecurityIdentifier.Value))continue;
                // ProgramData may allow ordinary new directory creation, but
                // Directory 0x2/0x4 permit ordinary child creation; no existing
                // object replacement/delete, attributes/EA or ACL/owner changes.
                Check((unchecked((uint)ace.AccessMask)&0x500d0150u)==0,"untrusted ancestor replacement rights");
            }
        }finally{LocalFree(sd);}
    }
    // Reuse the exact existing trusted system ancestor policy in the separate
    // W3-C read-only retained stage lease. This does not open or mutate SCM.
    internal static string RequireW3CCommonRoot(){return CommonRoot();}
    internal static void RequireW3CTrustedAncestor(SafeFileHandle h){TrustedAncestor(h);}
    static List<string> BoundedEntries(string path,int bound){
        var result=new List<string>();foreach(string item in Directory.EnumerateFileSystemEntries(path)){Check(result.Count<bound,"archive inventory exceeds bound");result.Add(item);}return result;
    }
    sealed class AncestorPin : IDisposable {
        internal readonly string PathName,Identity;internal readonly SafeFileHandle Handle;
        internal AncestorPin(string path){PathName=path;Handle=CreateFileW(path,ReadAttributes,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
            try{Identity=Id(Inspect(Handle,true));TrustedAncestor(Handle);}catch{Handle.Dispose();throw;}}
        public void Dispose(){Handle.Dispose();}
    }
    static void RetainAncestors(string root,List<AncestorPin> pins){
        Check(pins.Count==0,"ancestor pins already retained");var stack=new Stack<string>();
        for(DirectoryInfo d=new DirectoryInfo(root);d!=null;d=d.Parent)stack.Push(d.FullName);
        while(stack.Count>0)pins.Add(new AncestorPin(stack.Pop()));
        RecheckAncestors(pins);
    }
    static void RecheckAncestors(List<AncestorPin> pins){
        Check(pins.Count>0,"archive ancestor leases missing");foreach(AncestorPin pin in pins){
            Check(Id(Inspect(pin.Handle,true))==pin.Identity,"retained ancestor identity changed");TrustedAncestor(pin.Handle);
            using(SafeFileHandle named=CreateFileW(pin.PathName,ReadAttributes,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
                Check(Id(Inspect(named,true))==pin.Identity,"named ancestor identity changed");TrustedAncestor(named);}
        }
    }
    static SafeFileHandle Open(string path,bool directory){
        SafeFileHandle h=CreateFileW(path,directory?ReadAttributes:ReadData,directory?3u:1u,IntPtr.Zero,3,0x00200000|(directory?0x02000000u:0),IntPtr.Zero);
        try{Inspect(h,directory);Acl(h,directory?E.RootAcl:E.FileAcl);return h;}
        catch{h.Dispose();throw;}
    }
    public string CreateNewProtectedRoot(E.Binding expected){
        RequireFreshAuthenticatedBinding(expected);Check(!rootAttempted,"archive root creation already attempted");rootAttempted=true;
        // Hold direct ancestor handles from root to ProgramData, no delete sharing.
        RetainAncestors(binding.Common,ancestors);
        RequireFreshAuthenticatedBinding(expected);RecheckAncestors(ancestors);
        IntPtr sd;uint n;Native(ConvertStringSecurityDescriptorToSecurityDescriptorW(E.RootAcl,1,out sd,out n));
        try{SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};RecheckAncestors(ancestors);Native(CreateDirectoryW(binding.ArchiveRoot,ref sa));}
        finally{LocalFree(sd);}
        retainedRoot=Open(binding.ArchiveRoot,true);rootId=Id(Inspect(retainedRoot,true));
        Check(BoundedEntries(binding.ArchiveRoot,2).Count==0,"new archive not empty");return rootId;
    }
    public FixedStageHost.StageVerification ObserveVerifiedStage(E.Binding expected){
        RequireFreshAuthenticatedBinding(expected);
        FixedStageHost.StageVerification verified=stage.VerifyStage();
        RequireFreshAuthenticatedBinding(expected);return verified;
    }
    void VerifyRoot(){
        RecheckAncestors(ancestors);
        Check(retainedRoot!=null&&!retainedRoot.IsClosed&&Id(Inspect(retainedRoot,true))==rootId,"retained archive root changed");Acl(retainedRoot,E.RootAcl);
        using(SafeFileHandle named=Open(binding.ArchiveRoot,true))Check(Id(Inspect(named,true))==rootId,"archive path replaced");
    }
    static byte[] Read(FileStream f){
        Check(f.Length>0&&f.Length<=Cap,"archive file size invalid");f.Position=0;byte[] b=new byte[(int)f.Length];int off=0;
        while(off<b.Length){int n=f.Read(b,off,b.Length-off);Check(n>0,"archive readback short");off+=n;}
        Check(f.ReadByte()==-1,"archive changed while reading");return b;
    }
    static bool Equal(byte[] a,byte[] b){if(a==null||b==null||a.Length!=b.Length)return false;for(int i=0;i<a.Length;i++)if(a[i]!=b[i])return false;return true;}
    static bool KnownName(string name){return name==E.ObservationName||name==E.FinalName;}
    public E.Snapshot ReadProtected(E.Binding expected){
        Same(expected);VerifyRoot();var inventory=new List<E.FileObservation>();var seen=new HashSet<string>(StringComparer.Ordinal);
        foreach(string path in BoundedEntries(binding.ArchiveRoot,2)){
            string name=Path.GetFileName(path);FileStream lease=null;string pin=null;
            Check(KnownName(name)&&seen.Add(name)&&files.TryGetValue(name,out lease)&&ids.TryGetValue(name,out pin),"unowned archive object");
            FI info=Inspect(lease.SafeFileHandle,false);Acl(lease.SafeFileHandle,E.FileAcl);Check(Id(info)==pin,"retained archive file identity changed");
            using(SafeFileHandle h=Open(path,false))using(FileStream fresh=new FileStream(h,FileAccess.Read)){
                FI observed=Inspect(h,false);byte[] bytes=Read(fresh);Check(Id(observed)==pin&&Equal(bytes,Read(lease)),"named archive file changed");
                inventory.Add(new E.FileObservation(name,pin,E.FileAcl,true,observed.links,bytes));
            }
        }
        Check(seen.Count==files.Count&&BoundedEntries(binding.ArchiveRoot,2).Count==seen.Count,"archive inventory changed");VerifyRoot();
        return new E.Snapshot(binding.ArchiveRoot,rootId,E.RootAcl,true,inventory.ToArray());
    }
    public void WriteNewAndFlush(E.Binding expected,string name,byte[] exactBytes){
        RequireFreshAuthenticatedBinding(expected);VerifyRoot();Check(KnownName(name)&&exactBytes!=null&&exactBytes.Length>0&&exactBytes.Length<=Cap,"invalid exact receipt");
        if(name==E.ObservationName){Check(!observationAttempted&&files.Count==0,"observation write already attempted");observationAttempted=true;}
        else{Check(!finalAttempted&&files.Count==1&&files.ContainsKey(E.ObservationName),"final write not permitted");finalAttempted=true;}
        ReadProtected(expected);
        string path=Path.Combine(binding.ArchiveRoot,name),id=null;
        IntPtr sd;uint n;Native(ConvertStringSecurityDescriptorToSecurityDescriptorW(E.FileAcl,1,out sd,out n));
        try{
            SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};
            VerifyRoot();using(SafeFileHandle h=CreateFileSecure(path,0xc0020080,0,ref sa,1,0x80200000,IntPtr.Zero)){
                FI info=Inspect(h,false);Acl(h,E.FileAcl);id=Id(info);
                using(FileStream f=new FileStream(h,FileAccess.ReadWrite)){
                    f.Write(exactBytes,0,exactBytes.Length);f.Flush(true);
                    Check(Equal(Read(f),exactBytes)&&Id(Inspect(h,false))==id,"exclusive archive write/readback changed");
                }
            }
        }finally{LocalFree(sd);}
        SafeFileHandle named=Open(path,false);
        try{
            FileStream lease=new FileStream(named,FileAccess.Read);try{Check(Id(Inspect(named,false))==id&&Equal(Read(lease),exactBytes),"archive read lease differs");files.Add(name,lease);ids.Add(name,id);}
            catch{lease.Dispose();throw;}
        }catch{named.Dispose();throw;}
        ReadProtected(expected);
    }
    static uint AccountStatus(string run){
        IntPtr buffer;uint status=NetUserGetInfo(null,"AGF"+run.Substring(0,16),1,out buffer);
        if(buffer!=IntPtr.Zero)Check(NetApiBufferFree(buffer)==0,"SAM buffer release failed");return status;
    }
    static int ServiceError(string run){
        IntPtr scm=OpenSCManagerW(null,null,1);Native(scm!=IntPtr.Zero);
        try{IntPtr service=OpenServiceW(scm,"AIOSGovernorFixture-"+run,4);int error=Marshal.GetLastWin32Error();
            if(service!=IntPtr.Zero){Native(CloseServiceHandle(service));return 0;}return error;
        }finally{Native(CloseServiceHandle(scm));}
    }
    static int PipeError(string run){bool found=WaitNamedPipeW(@"\\.\pipe\aios-governor-service-"+run,1);int error=Marshal.GetLastWin32Error();return found?0:error;}
    static ulong Birth(IntPtr h,uint pid){
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT();Check(GetProcessId(h)==pid&&GetProcessTimes(h,out c,out e,out k,out u)&&c.Value!=0&&WaitForSingleObject(h,0)==258,"matching fixture process identity uncertain");return c.Value;
    }
    // A bounded run-path observation, not an inventory of host jobs or all
    // possible historical aliases. Caller separately proves no launch state.
    bool NoFixtureImage(){return NoFixtureImagePath(Path.Combine(binding.StageRoot,"fixture.exe"));}
    static bool NoFixtureImagePath(string image){
        IntPtr snapshot=CreateToolhelp32Snapshot(2,0);Native(snapshot!=IntPtr.Zero&&snapshot!=Invalid);
        Stopwatch clock=Stopwatch.StartNew();
        try{
            ProcessEntry e=new ProcessEntry();e.size=(uint)Marshal.SizeOf(typeof(ProcessEntry));Native(Process32FirstW(snapshot,ref e));int count=0;
            while(true){
                Check(++count<=65536&&clock.ElapsedMilliseconds<2000&&!String.IsNullOrEmpty(e.executable),"fixture image observation incomplete");
                if(String.Equals(e.executable,"fixture.exe",StringComparison.OrdinalIgnoreCase)){
                    IntPtr h=OpenProcess(0x101000,false,e.pid);Native(h!=IntPtr.Zero);
                    try{ulong birth=Birth(h,e.pid);uint size=4096;StringBuilder path=new StringBuilder((int)size);Native(QueryFullProcessImageNameW(h,0,path,ref size));
                        Check(size>0&&size<4096&&Birth(h,e.pid)==birth,"candidate image identity changed");
                        if(String.Equals(path.ToString(),image,StringComparison.OrdinalIgnoreCase))return false;
                    }finally{CloseHandle(h);}
                }
                e.size=(uint)Marshal.SizeOf(typeof(ProcessEntry));
                if(!Process32NextW(snapshot,ref e)){Check(Marshal.GetLastWin32Error()==18,"process snapshot enumeration incomplete");break;}
            }
            return true;
        }finally{CloseHandle(snapshot);}
    }
    E.Absence AbsenceOnce(){
        uint account=AccountStatus(binding.Run);int service=ServiceError(binding.Run),pipe=PipeError(binding.Run);
        uint[] attrs=new uint[3];int[] errors=new int[3];
        string[] paths={binding.StageRoot,Path.Combine(binding.Common,"AIOSGovernorServiceEvidence-"+binding.Run),Path.Combine(binding.Common,"AIOSGovernorAccountJournal-"+binding.Run)};
        for(int i=0;i<3;i++){attrs[i]=GetFileAttributesW(paths[i]);errors[i]=Marshal.GetLastWin32Error();}
        return new E.Absence(account,service,pipe,attrs,errors,NoFixtureImage());
    }
    public E.Absence ObserveFinalAbsence(E.Binding expected){
        RequireFreshAuthenticatedBinding(expected);E.Absence a=AbsenceOnce();a.Verify();
        E.Absence b=AbsenceOnce();b.Verify();RequireFreshAuthenticatedBinding(expected);return b;
    }
    public string VerifyAccountOnlyArchive(E.Binding expected){
        RequireFreshAuthenticatedBinding(expected);
        RecoveryRootDraft.VerifiedAccountArchive token=accountArchive();Check(token!=null,"retained account-only archive missing");
        token.VerifyAccountOnlyFor(binding.Run,binding.DeniedSid,binding.ControllerPid,binding.ControllerBirth);
        return token.ManifestHash;
    }
    public string VerifyStageJournalFinal(E.Binding expected){
        RequireFreshAuthenticatedBinding(expected);Check(stageJournal!=null,"retained stage journal required");
        stageJournal.VerifyFinal();return stageJournal.RootIdentity+":"+stageJournal.FinalHash;
    }
    public void Dispose(){
        if(disposed)return;disposed=true;foreach(FileStream lease in files.Values)lease.Dispose();files.Clear();ids.Clear();
        if(retainedRoot!=null)retainedRoot.Dispose();for(int i=ancestors.Count-1;i>=0;i--)ancestors[i].Dispose();ancestors.Clear();
        // Preserve all source/partial archive files on failure; never delete.
    }
}
