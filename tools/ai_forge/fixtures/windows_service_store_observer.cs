// Source-only independent observer for the disposable service fixture.
// Calls are handle-based, metadata-only, and never authorize admission.
// Caller must retain an independently verified broker process handle with
// PROCESS_DUP_HANDLE and provide three service-owned minimal-access handles.
using System;
using System.ComponentModel;
using System.Collections.Generic;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal static class WindowsServiceStoreObserver {
    const uint MetadataOnly = 0x00020080; // READ_CONTROL | FILE_READ_ATTRIBUTES
    const uint FullControl = 0x001f01ff;
    const uint DirectoryAttribute = 0x10, ReparseAttribute = 0x400;
    const uint OwnerAndDacl = 5;
    const int FileObject = 1;
    const uint NonInheritable = 1;
    const uint MaxPathChars = 4096;

    [StructLayout(LayoutKind.Sequential)] struct FT {
        public uint Low, High;
        public ulong Value { get { return ((ulong)High << 32) | Low; } }
    }
    [StructLayout(LayoutKind.Sequential)] struct FileMetadata {
        public uint Attributes; public FT Created, Accessed, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
        public ulong Index { get { return ((ulong)IndexHigh << 32) | IndexLow; } }
        public ulong Size { get { return ((ulong)SizeHigh << 32) | SizeLow; } }
    }
    // Documented PUBLIC_OBJECT_BASIC_INFORMATION prefix in winternl.h.
    [StructLayout(LayoutKind.Sequential)] struct ObjectBasic {
        public uint Attributes, GrantedAccess, HandleCount, PointerCount;
        [MarshalAs(UnmanagedType.ByValArray, SizeConst=10)] public uint[] Reserved;
    }
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll")] static extern uint GetCurrentProcessId();
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetProcessId(IntPtr handle);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr process,out FT creation,out FT exit,out FT kernel,out FT user);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr handle,uint milliseconds);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr process,uint access,out IntPtr token);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool DuplicateHandle(
        IntPtr sourceProcess, IntPtr sourceHandle, IntPtr targetProcess,
        out SafeFileHandle targetHandle, uint access, bool inherit, uint options);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetHandleInformation(SafeFileHandle h,out uint flags);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetFileType(SafeFileHandle h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out FileMetadata info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder path,uint size,uint flags);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern uint QueryDosDeviceW(string name,StringBuilder target,uint size);
    [DllImport("advapi32.dll",SetLastError=true)]
    static extern uint GetSecurityInfo(SafeFileHandle h,int objectType,uint securityInfo,
        out IntPtr owner,IntPtr group,out IntPtr dacl,IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr h);
    [DllImport("ntdll.dll")]
    static extern int NtQueryObject(SafeFileHandle h,int informationClass,IntPtr information,
        uint length,out uint returned);

    public sealed class Observation {
        public readonly string Kind, Owner, Dacl, DosPath, NtPath;
        public readonly uint Volume, Links, Attributes;
        public readonly ulong FileIndex, Size, CreationFileTime;
        public readonly bool DirectObject;
        internal Observation(string kind,string owner,string dacl,string dos,string nt,
            uint volume,uint links,uint attributes,ulong index,ulong size,ulong created) {
            Kind=kind; Owner=owner; Dacl=dacl; DosPath=dos; NtPath=nt;
            Volume=volume; Links=links; Attributes=attributes; FileIndex=index;
            Size=size; CreationFileTime=created; DirectObject=true;
        }
    }

    static void Check(bool condition,string message) {
        if(!condition) throw new InvalidOperationException(message);
    }
    static void Native(bool condition) {
        if(!condition) throw new Win32Exception(Marshal.GetLastWin32Error());
    }
    static string ExpectedServiceSid(string run) {
        byte[] digest;
        using(SHA1 sha=SHA1.Create())
            digest=sha.ComputeHash(Encoding.Unicode.GetBytes(("AIOSGovernorFixture-"+run).ToUpperInvariant()));
        string sid="S-1-5-80";
        for(int i=0;i<5;i++){
            int p=i*4;
            uint n=(uint)digest[p]|((uint)digest[p+1]<<8)|((uint)digest[p+2]<<16)|((uint)digest[p+3]<<24);
            sid+="-"+n.ToString(CultureInfo.InvariantCulture);
        }
        return sid;
    }
    static void VerifyAccess(SafeFileHandle h) {
        uint flags;
        Native(GetHandleInformation(h,out flags));
        Check((flags & NonInheritable)==0,"duplicated handle inherited");
        int length=Marshal.SizeOf(typeof(ObjectBasic));
        IntPtr buffer=Marshal.AllocHGlobal(length);
        try {
            uint returned;
            int status=NtQueryObject(h,0,buffer,(uint)length,out returned);
            Check(status==0 && returned==(uint)length,"metadata handle access unavailable");
            ObjectBasic info=(ObjectBasic)Marshal.PtrToStructure(buffer,typeof(ObjectBasic));
            Check(info.GrantedAccess==MetadataOnly,"duplicated access not metadata-only");
        } finally { Marshal.FreeHGlobal(buffer); }
    }
    static SafeFileHandle DuplicateMetadata(IntPtr broker,IntPtr source) {
        Check(source!=IntPtr.Zero && source!=new IntPtr(-1),"invalid source handle");
        SafeFileHandle result;
        Native(DuplicateHandle(broker,source,GetCurrentProcess(),out result,MetadataOnly,false,0));
        try {
            Check(result!=null && !result.IsInvalid,"metadata duplicate unavailable");
            VerifyAccess(result);
            return result;
        } catch { if(result!=null)result.Dispose(); throw; }
    }
    static string FinalName(SafeFileHandle handle,uint flags) {
        StringBuilder path=new StringBuilder((int)MaxPathChars);
        uint n=GetFinalPathNameByHandleW(handle,path,MaxPathChars,flags);
        Check(n>0 && n<MaxPathChars && path.Length==(int)n,"final path unavailable");
        return path.ToString();
    }
    static string DosDevice(string drive) {
        StringBuilder path=new StringBuilder((int)MaxPathChars);
        uint n=QueryDosDeviceW(drive,path,MaxPathChars);
        Check(n>0 && n<MaxPathChars,"local DOS device unavailable");
        string result=path.ToString();
        int end=result.IndexOf('\0');
        if(end>=0) result=result.Substring(0,end);
        Check(Regex.IsMatch(result,@"\A\\Device\\HarddiskVolume[0-9]+\z",RegexOptions.IgnoreCase),
              "unexpected drive mapping");
        return result;
    }
    static string VerifyAcl(SafeFileHandle handle,string broker,bool directory) {
        IntPtr owner,dacl,descriptor;
        uint error=GetSecurityInfo(handle,FileObject,OwnerAndDacl,out owner,IntPtr.Zero,
            out dacl,IntPtr.Zero,out descriptor);
        if(error!=0) throw new Win32Exception(unchecked((int)error));
        try {
            Check(owner!=IntPtr.Zero && dacl!=IntPtr.Zero && descriptor!=IntPtr.Zero,
                  "missing owner or DACL");
            uint n=GetSecurityDescriptorLength(descriptor);
            Check(n>=20 && n<=8192,"security descriptor size outside bound");
            byte[] binary=new byte[(int)n];
            Marshal.Copy(descriptor,binary,0,binary.Length);
            RawSecurityDescriptor sd=new RawSecurityDescriptor(binary,0);
            Check(sd.Owner!=null && sd.Owner.Value==broker
                && (sd.ControlFlags & ControlFlags.DiscretionaryAclPresent)!=0
                && ((sd.ControlFlags & ControlFlags.DiscretionaryAclProtected)!=0)==directory
                && sd.DiscretionaryAcl!=null && sd.DiscretionaryAcl.Count==1,
                "unexpected protected-store descriptor");
            CommonAce ace=sd.DiscretionaryAcl[0] as CommonAce;
            AceFlags expectedFlags=directory?(AceFlags.ObjectInherit|AceFlags.ContainerInherit):AceFlags.Inherited;
            Check(ace!=null && ace.AceType==AceType.AccessAllowed && ace.AceQualifier==AceQualifier.AccessAllowed
                && !ace.IsCallback && ace.OpaqueLength==0 && ace.SecurityIdentifier.Value==broker
                && unchecked((uint)ace.AccessMask)==FullControl && ace.AceFlags==expectedFlags,
                "unexpected protected-store ACE");
            // Canonical output derived only after raw exact owner/DACL verification.
            return directory?"D:P(A;OICI;FA;;;"+broker+")":"D:(A;ID;FA;;;"+broker+")";
        } finally { if(descriptor!=IntPtr.Zero)LocalFree(descriptor); }
    }
    static Observation Read(SafeFileHandle handle,string kind,string expected,string broker,bool directory,bool allowEmpty=false) {
        VerifyAccess(handle);
        Check(GetFileType(handle)==1,"store object not disk");
        FileMetadata info; Native(GetFileInformationByHandle(handle,out info));
        Check((info.Attributes & ReparseAttribute)==0
            && ((info.Attributes & DirectoryAttribute)!=0)==directory
            && info.Index!=0 && info.Created.Value!=0
            && (directory || (info.Links==1 && (allowEmpty||info.Size>0))),"invalid store object metadata");
        string dos=FinalName(handle,0); // FILE_NAME_NORMALIZED | VOLUME_NAME_DOS
        string nt=FinalName(handle,2); // FILE_NAME_NORMALIZED | VOLUME_NAME_NT
        string expectedDos=@"\\?\"+expected;
        string expectedNt=DosDevice(expected.Substring(0,2))+expected.Substring(2);
        Check(String.Equals(dos,expectedDos,StringComparison.OrdinalIgnoreCase)
            && String.Equals(nt,expectedNt,StringComparison.OrdinalIgnoreCase),
            "store path differs from exact fixture object");
        string dacl=VerifyAcl(handle,broker,directory);
        return new Observation(kind,broker,dacl,dos,nt,info.Volume,info.Links,info.Attributes,
                               info.Index,info.Size,info.Created.Value);
    }
    static bool Stable(Observation a,Observation b) {
        return a.Kind==b.Kind && a.Owner==b.Owner && a.Dacl==b.Dacl
            && a.DosPath==b.DosPath && a.NtPath==b.NtPath
            && a.Volume==b.Volume && a.Links==b.Links && a.Attributes==b.Attributes
            && a.FileIndex==b.FileIndex && a.Size==b.Size
            && a.CreationFileTime==b.CreationFileTime && a.DirectObject && b.DirectObject;
    }
    // No source handle is closed; no service, filesystem, ACL, privilege, or
    // account is modified. All controller duplicates close even on failure.
    public static Observation[] Inspect(IntPtr retainedBrokerProcess,string run,string brokerSid,
        IntPtr protectedDirHandle,IntPtr sqliteHandle,IntPtr journalHandle) {
        Check(retainedBrokerProcess!=IntPtr.Zero && retainedBrokerProcess!=new IntPtr(-1)
            && run!=null && Regex.IsMatch(run,@"\A[0-9a-f]{32}\z"),"invalid fixture context");
        uint pid=GetProcessId(retainedBrokerProcess);
        Check(pid!=0 && pid!=GetCurrentProcessId(),"verified separate broker process required");
        Check(brokerSid==ExpectedServiceSid(run),"service SID differs from run name");
        Check(protectedDirHandle!=sqliteHandle && protectedDirHandle!=journalHandle
              && sqliteHandle!=journalHandle,"duplicate source handle");
        string basePath=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check(Regex.IsMatch(basePath,@"\A[A-Za-z]:\\") && Path.GetFullPath(basePath)==basePath
            && new DriveInfo(Path.GetPathRoot(basePath)).DriveType==DriveType.Fixed,"fixed canonical ProgramData required");
        string root=Path.Combine(basePath,"AIOSGovernorFixture-"+run,"protected");
        string db=Path.Combine(root,"fixture.sqlite");
        string journal=db+"-journal";
        using(SafeFileHandle directory=DuplicateMetadata(retainedBrokerProcess,protectedDirHandle))
        using(SafeFileHandle sqlite=DuplicateMetadata(retainedBrokerProcess,sqliteHandle))
        using(SafeFileHandle rollback=DuplicateMetadata(retainedBrokerProcess,journalHandle)) {
            Observation[] first={Read(directory,"directory",root,brokerSid,true),
                Read(sqlite,"sqlite",db,brokerSid,false),Read(rollback,"journal",journal,brokerSid,false)};
            Observation[] second={Read(directory,"directory",root,brokerSid,true),
                Read(sqlite,"sqlite",db,brokerSid,false),Read(rollback,"journal",journal,brokerSid,false)};
            for(int i=0;i<first.Length;i++) Check(Stable(first[i],second[i]),"store metadata changed");
            Check(first[0].Volume==first[1].Volume && first[0].Volume==first[2].Volume
                && first[0].FileIndex!=first[1].FileIndex && first[0].FileIndex!=first[2].FileIndex
                && first[1].FileIndex!=first[2].FileIndex && first[2].Size>0
                && GetProcessId(retainedBrokerProcess)==pid,"ambiguous store identity");
            return second;
        }
    }

    // Separate managed-store metadata probe; no caller or executable entrypoint.
    // Exact phase object shape only: these rows do NOT prove inventory absence,
    // lock exclusivity, database contents, admission or dispatch. The protected
    // service must hold its actual handles and controller must authenticate the
    // original SCM identity/image and startup barrier before any future use.
    internal enum ManagedPhase { Empty=1, Dirty=2, Clean=3 }
    static bool ManagedPhaseKnown(ManagedPhase phase) {
        return phase==ManagedPhase.Empty||phase==ManagedPhase.Dirty||phase==ManagedPhase.Clean;
    }
    static string ManagedSid(string run) {
        Check(run!=null&&Regex.IsMatch(run,@"\A[0-9a-f]{32}\z")&&run!=new string('0',32),"exact nonzero run required");
        return ExpectedServiceSid(run);
    }
    internal static bool MatchesManagedPhase(ManagedPhase phase,string run,string broker,string root,string device,Observation[] rows) {
        if(!ManagedPhaseKnown(phase)||run==null||!Regex.IsMatch(run,@"\A[0-9a-f]{32}\z")||run==new string('0',32)||broker!=ExpectedServiceSid(run)||
            root==null||!Regex.IsMatch(root,@"\A[A-Z]:\\ProgramData\\AIOSGovernorFixture-"+run+@"\\protected\z")||
            device==null||!Regex.IsMatch(device,@"\A\\Device\\HarddiskVolume[0-9]+\z",RegexOptions.IgnoreCase)||
            rows==null||rows.Length!=(phase==ManagedPhase.Dirty?4:3))return false;
        string[] kinds={"directory","lock","database","journal"};
        string[] suffixes={"",@"\broker.lock",@"\managed.sqlite",@"\managed.sqlite-journal"};
        var indexes=new HashSet<ulong>();uint volume=rows[0]==null?0:rows[0].Volume;
        for(int i=0;i<rows.Length;i++){
            Observation row=rows[i];bool directory=i==0;
            if(row==null||row.Kind!=kinds[i]||row.Owner!=broker||row.Dacl!=(directory?"D:P(A;OICI;FA;;;"+broker+")":"D:(A;ID;FA;;;"+broker+")")||
                !String.Equals(row.DosPath,@"\\?\"+root+suffixes[i],StringComparison.OrdinalIgnoreCase)||
                !String.Equals(row.NtPath,device+root.Substring(2)+suffixes[i],StringComparison.OrdinalIgnoreCase)||
                !row.DirectObject||row.Volume!=volume||row.FileIndex==0||row.CreationFileTime==0||!indexes.Add(row.FileIndex)||
                (row.Attributes&ReparseAttribute)!=0||((row.Attributes&DirectoryAttribute)!=0)!=directory||(!directory&&row.Links!=1))return false;
            if((i==1&&row.Size!=0)||(i==2&&phase==ManagedPhase.Empty&&row.Size!=0)||
                (i==2&&phase==ManagedPhase.Clean&&row.Size==0)||(i==3&&row.Size==0))return false;
        }
        return true;
    }
    internal static bool SameManagedPins(Observation[] before,Observation[] after) {
        // Call only after both phases independently match their approved shape.
        if(before==null||after==null||before.Length<3||before.Length>4||after.Length<3||after.Length>4)return false;
        for(int i=0;i<3;i++){
            Observation a=before[i],b=after[i];
            if(a==null||b==null||a.Kind!=b.Kind||a.Owner!=b.Owner||a.Dacl!=b.Dacl||a.DosPath!=b.DosPath||a.NtPath!=b.NtPath||
                a.Volume!=b.Volume||a.FileIndex!=b.FileIndex||a.CreationFileTime!=b.CreationFileTime||a.Links!=b.Links||
                a.Attributes!=b.Attributes||!a.DirectObject||!b.DirectObject)return false;
        }
        return true;
    }
    static void CheckManagedBroker(IntPtr process,uint expectedPid,ulong expectedBirth,string broker) {
        Check(process!=IntPtr.Zero&&process!=new IntPtr(-1)&&expectedPid!=0&&expectedPid!=GetCurrentProcessId()&&expectedBirth!=0,
            "independently retained broker pin required");
        FT born,exit,kernel,user;
        Check(GetProcessId(process)==expectedPid&&GetProcessTimes(process,out born,out exit,out kernel,out user)&&born.Value==expectedBirth&&
            WaitForSingleObject(process,0)==258,"retained broker identity changed or exited");
        IntPtr token;Native(OpenProcessToken(process,8,out token));
        try{using(WindowsIdentity id=new WindowsIdentity(token))Check(id.User!=null&&id.User.Value==broker,"broker TokenUser mismatch");}
        finally{Native(CloseHandle(token));}
        Check(GetProcessId(process)==expectedPid&&GetProcessTimes(process,out born,out exit,out kernel,out user)&&born.Value==expectedBirth&&
            WaitForSingleObject(process,0)==258,"retained broker changed during token observation");
    }
    static void ManagedBudget(Stopwatch clock){Check(clock.ElapsedMilliseconds<2000,"managed metadata capture deadline elapsed");}
    static void CloseManagedDuplicate(SafeFileHandle h){
        IntPtr raw=h.DangerousGetHandle();h.SetHandleAsInvalid(); // never retry an uncertain native close
        try{Native(CloseHandle(raw));}finally{h.Dispose();}
    }
    internal static Observation[] InspectManaged(IntPtr retainedBrokerProcess,uint expectedPid,ulong expectedBirth,string run,string broker,
        ManagedPhase phase,IntPtr rootHandle,IntPtr lockHandle,IntPtr databaseHandle,IntPtr journalHandle){
        Check(ManagedPhaseKnown(phase)&&broker==ManagedSid(run),"managed phase/service SID mismatch");
        var clock=Stopwatch.StartNew();CheckManagedBroker(retainedBrokerProcess,expectedPid,expectedBirth,broker);ManagedBudget(clock);
        IntPtr[] references=phase==ManagedPhase.Dirty?new[]{rootHandle,lockHandle,databaseHandle,journalHandle}:new[]{rootHandle,lockHandle,databaseHandle};
        Check(phase==ManagedPhase.Dirty?journalHandle!=IntPtr.Zero:journalHandle==IntPtr.Zero,"unexpected journal reference");
        var seen=new HashSet<IntPtr>();foreach(IntPtr value in references)Check(value!=IntPtr.Zero&&value!=new IntPtr(-1)&&seen.Add(value),"invalid/duplicate handle reference");
        string common=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        string drive=Path.GetPathRoot(Environment.SystemDirectory);
        Check(drive!=null&&Regex.IsMatch(drive,@"\A[A-Z]:\\\z")&&common==Path.Combine(drive,"ProgramData")&&
            new DriveInfo(drive).DriveType==DriveType.Fixed&&new DriveInfo(drive).DriveFormat=="NTFS","direct system NTFS ProgramData required");
        string root=Path.Combine(common,"AIOSGovernorFixture-"+run,"protected");string device=DosDevice(drive.Substring(0,2));
        string[] kinds={"directory","lock","database","journal"};string[] paths={root,Path.Combine(root,"broker.lock"),Path.Combine(root,"managed.sqlite"),Path.Combine(root,"managed.sqlite-journal")};
        var handles=new List<SafeFileHandle>();Observation[] observed=null;
        try{
            foreach(IntPtr reference in references){ManagedBudget(clock);handles.Add(DuplicateMetadata(retainedBrokerProcess,reference));}
            Observation[][] samples={new Observation[handles.Count],new Observation[handles.Count]};
            for(int j=0;j<2;j++){
                for(int i=0;i<handles.Count;i++){
                    ManagedBudget(clock);samples[j][i]=Read(handles[i],kinds[i],paths[i],broker,i==0,i==1||i==2);
                }
                Check(MatchesManagedPhase(phase,run,broker,root,device,samples[j]),"managed phase object metadata mismatch");
            }
            for(int i=0;i<handles.Count;i++)Check(Stable(samples[0][i],samples[1][i]),"managed metadata changed during capture");
            observed=samples[1];
        }finally{
            Exception failed=null;foreach(SafeFileHandle handle in handles)try{CloseManagedDuplicate(handle);}catch(Exception e){if(failed==null)failed=e;}
            if(failed!=null)throw new InvalidOperationException("managed metadata duplicate closure unverified",failed);
        }
        CheckManagedBroker(retainedBrokerProcess,expectedPid,expectedBirth,broker);ManagedBudget(clock);
        return observed; // sampled metadata only; original broker handles remain owned by broker
    }

}
