// W3-B-only protected manifest, adapted from the reviewed W2 manifest.
// Exact V2 four-file protected launch bundle. No Main, staging, launch or elevation.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.IO;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

internal sealed class FixtureW3BManifestV2 : IDisposable {
    [StructLayout(LayoutKind.Sequential)] struct FT {public uint low,high;}
    [StructLayout(LayoutKind.Sequential)] struct FI {public uint attrs;public FT create,access,write;public uint volume,high,low,links,indexHigh,indexLow;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h,out FI i);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder name,uint size,uint flags);
    [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,uint kind,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
    [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
    [DllImport("shell32.dll")] static extern int SHGetKnownFolderPath(ref Guid folder,uint flags,IntPtr token,out IntPtr path);
    const string BA="S-1-5-32-544", SY="S-1-5-18", BU="S-1-5-32-545", AU="S-1-5-11", TI="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const string LaunchPrefix="AIOSGovernorW3B-", Obs8LaunchPrefix="AIOSGovernorW3BOBS8-", Obs8TempPrefix="AIOSGovernorW3BOBS8Temp-", LifecycleLaunchPrefix="AIOSGovernorW3BLifecycle-", LifecycleTempPrefix="AIOSGovernorW3BLifecycleTemp-";
    internal readonly bool IsObs8,IsLifecycleActor,IsLifecycleChild;
    bool IsLifecycleBundle{get{return IsLifecycleActor||IsLifecycleChild;}}
    internal bool IsStageObservation{get{return IsObs8||IsLifecycleActor;}}
    readonly List<DirectoryPin> directories=new List<DirectoryPin>();
    DirectoryPin obs8TempPin;
    readonly string obs8Temp;
    FilePin manifest,controllerImage,fixtureImage,bootstrapImage,lifecycleControllerImage;
    bool disposed;
    internal readonly string Run,ImageSha256,ManifestSha256,Image,FixtureSha256,BootstrapSha256,BootstrapImage,LifecycleControllerSha256,LifecycleControllerImage;
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static void Native(bool ok){if(!ok)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static bool Digest(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{64}\z")&&s!=new string('0',64);}
    static string Hex(byte[] b){return BitConverter.ToString(b).Replace("-","").ToLowerInvariant();}
    static bool TrustedOwner(string sid){return sid==BA||sid==SY||sid==TI;}
    static RawSecurityDescriptor Security(SafeFileHandle h){
        IntPtr owner,group,dacl,sacl,descriptor;
        Check(GetSecurityInfo(h.DangerousGetHandle(),1,5,out owner,out group,out dacl,out sacl,out descriptor)==0&&descriptor!=IntPtr.Zero,"launch ACL observation unavailable");
        try{
            uint size=GetSecurityDescriptorLength(descriptor);Check(size>=20&&size<=65536,"invalid launch ACL size");
            byte[] data=new byte[(int)size];Marshal.Copy(descriptor,data,0,data.Length);return new RawSecurityDescriptor(data,0);
        }finally{LocalFree(descriptor);}
    }
    static bool ProtectedLaunchAcl(RawSecurityDescriptor raw){
        if(raw==null||raw.Owner==null||raw.Owner.Value!=BA||
            (raw.ControlFlags&ControlFlags.DiscretionaryAclProtected)==0||raw.DiscretionaryAcl==null||raw.DiscretionaryAcl.Count!=3)return false;
        bool admin=false,system=false,readers=false;
        foreach(GenericAce generic in raw.DiscretionaryAcl){
            CommonAce ace=generic as CommonAce;
            if(ace==null||ace.IsCallback||ace.AceType!=AceType.AccessAllowed||ace.AceFlags!=AceFlags.None||ace.SecurityIdentifier==null)return false;
            string sid=ace.SecurityIdentifier.Value;
            if(sid==BA&&!admin&&ace.AccessMask==0x1f01ff)admin=true;
            else if(sid==SY&&!system&&ace.AccessMask==0x1f01ff)system=true;
            else if(sid==BU&&!readers&&ace.AccessMask==0x1200a9)readers=true;
            else return false;
        }
        return admin&&system&&readers;
    }
    // Pure helper: no file, token, process or elevation access.
    internal static bool IsProtectedLaunchAcl(string sddl){
        try{return ProtectedLaunchAcl(new RawSecurityDescriptor(sddl));}
        catch(ArgumentException){return false;}
    }
    static void TrustedAncestor(SafeFileHandle h,bool programFiles){
        RawSecurityDescriptor raw=Security(h);
        Check(raw.Owner!=null&&TrustedOwner(raw.Owner.Value)&&raw.DiscretionaryAcl!=null,"untrusted system launch ancestor owner or DACL");
        foreach(GenericAce generic in raw.DiscretionaryAcl){
            CommonAce ace=generic as CommonAce;
            Check(ace!=null&&!ace.IsCallback&&ace.SecurityIdentifier!=null&&(ace.AceType==AceType.AccessAllowed||ace.AceType==AceType.AccessDenied),"ambiguous system launch ancestor ACL");
            if(ace.AceType!=AceType.AccessAllowed||(ace.AceFlags&AceFlags.InheritOnly)!=0||TrustedOwner(ace.SecurityIdentifier.Value))continue;
            uint mask=unchecked((uint)ace.AccessMask);
            // No direct child replacement, ownership/DACL changes, generic
            // write/all or delete by untrusted principals. At volume root,
            // ordinary create-folder rights cannot replace existing Program
            // Files; at Program Files itself even creation is forbidden.
            uint unsafeMask=0x500d0150u|(programFiles?0x6u:0u);
            Check((mask&unsafeMask)==0,"untrusted write/delete on system launch ancestor");
        }
    }
    static string ProgramFilesRoot(){
        Check(IntPtr.Size==8,"x64 launch controller required");
        Guid id=new Guid("6d809377-6af0-444b-8957-a3773f02200e");
        IntPtr path;Check(SHGetKnownFolderPath(ref id,0,IntPtr.Zero,out path)==0&&path!=IntPtr.Zero,"system Program Files path unavailable");
        try{
            string value=Marshal.PtrToStringUni(path);
            Check(value!=null&&value==Path.GetFullPath(value)&&Regex.IsMatch(value,@"\A[A-Za-z]:\\")&&
                String.Equals(Path.GetPathRoot(value),Path.GetPathRoot(Environment.SystemDirectory),StringComparison.OrdinalIgnoreCase)&&
                String.Equals(value,Path.Combine(Path.GetPathRoot(Environment.SystemDirectory),"Program Files"),StringComparison.Ordinal),"canonical direct system Program Files required");
            return value;
        }finally{Marshal.FreeCoTaskMem(path);}
    }
    static void ExactLaunchSet(string directory,bool lifecycle){

        HashSet<string> expected=new HashSet<string>(new[]{"stage-control.exe","approved-run.txt","fixture.exe","startup-bootstrap.exe"},StringComparer.Ordinal);
        if(lifecycle)expected.Add("lifecycle-control.exe");
        foreach(string path in Directory.EnumerateFileSystemEntries(directory))Check(expected.Remove(Path.GetFileName(path)),"unexpected launch sidecar");
        Check(expected.Count==0,"launch artifact missing");
    }
    // Pure purpose-specific path/environment checks. Native construction only
    // supplies the verified system Program Files root and manifest run here.
    internal static string Obs8TempPath(string programFiles,string run){
        Check(programFiles!=null&&Regex.IsMatch(programFiles,@"\A[A-Za-z]:\\Program Files\z")&&run!=null&&Regex.IsMatch(run,@"\A[0-9a-f]{32}\z")&&run!=new string('0',32),"exact OBS8 TEMP path required");
        return programFiles+"\\"+Obs8TempPrefix+run;
    }
    internal static bool MatchesObs8TempEnvironment(string expected,string temp,string tmp){
        return expected!=null&&Regex.IsMatch(expected,@"\A[A-Za-z]:\\Program Files\\"+Obs8TempPrefix+@"[0-9a-f]{32}\z")&&!expected.EndsWith(new string('0',32),StringComparison.Ordinal)&&temp!=null&&tmp!=null&&String.Equals(expected,temp,StringComparison.Ordinal)&&String.Equals(expected,tmp,StringComparison.Ordinal);
    }
    internal static string LifecycleActorTempPath(string programFiles,string run){
        Check(programFiles!=null&&Regex.IsMatch(programFiles,@"\A[A-Za-z]:\\Program Files\z")&&run!=null&&Regex.IsMatch(run,@"\A[0-9a-f]{32}\z")&&run!=new string('0',32),"exact lifecycle TEMP path required");
        return programFiles+"\\"+LifecycleTempPrefix+run;
    }
    internal static bool MatchesLifecycleActorTempEnvironment(string expected,string temp,string tmp){
        return expected!=null&&Regex.IsMatch(expected,@"\A[A-Za-z]:\\Program Files\\"+LifecycleTempPrefix+@"[0-9a-f]{32}\z")&&!expected.EndsWith(new string('0',32),StringComparison.Ordinal)&&temp!=null&&tmp!=null&&String.Equals(expected,temp,StringComparison.Ordinal)&&String.Equals(expected,tmp,StringComparison.Ordinal);
    }
    bool MatchesObservationTemp(){return IsLifecycleBundle?MatchesLifecycleActorTempEnvironment(obs8Temp,Environment.GetEnvironmentVariable("TEMP"),Environment.GetEnvironmentVariable("TMP")):MatchesObs8TempEnvironment(obs8Temp,Environment.GetEnvironmentVariable("TEMP"),Environment.GetEnvironmentVariable("TMP"));}
    void VerifyObs8Temp(){
        if(!IsStageObservation&&!IsLifecycleChild)return;Check(obs8TempPin!=null&&MatchesObservationTemp(),"OBS8 TEMP environment or retained pin changed");
        obs8TempPin.Verify();using(var entries=Directory.EnumerateFileSystemEntries(obs8Temp).GetEnumerator()){Check(!entries.MoveNext(),"OBS8 TEMP must remain empty");}
        obs8TempPin.Verify();Check(MatchesObservationTemp(),"OBS8 TEMP environment changed");
    }
    static bool SameId(FI a,FI b){return a.volume==b.volume&&a.indexHigh==b.indexHigh&&a.indexLow==b.indexLow;}
    static FI Inspect(SafeFileHandle h,string path,bool directory,int bound){
        FI info;Native(!h.IsInvalid);Native(GetFileInformationByHandle(h,out info));
        Check((info.attrs&0x400)==0&&((info.attrs&0x10)!=0)==directory&&(info.indexHigh!=0||info.indexLow!=0)&&
            (directory||(info.links==1&&info.high==0&&info.low>0&&info.low<=(uint)bound)),"direct bounded artifact required");
        StringBuilder finalName=new StringBuilder(4096);uint n=GetFinalPathNameByHandleW(h,finalName,4096,0);
        Check(n>0&&n<4096&&String.Equals(finalName.ToString(),@"\\?\"+path,StringComparison.Ordinal),"named artifact path mismatch");return info;
    }
    sealed class DirectoryPin : IDisposable {
        readonly string path;readonly bool exact,programFiles;readonly SafeFileHandle handle;readonly FI identity;
        internal DirectoryPin(string name,bool protectedRoot,bool program){path=name;exact=protectedRoot;programFiles=program;handle=Open(path);
            try{identity=Inspect(handle,path,true,0);Validate(handle);}catch{handle.Dispose();throw;}}
        static SafeFileHandle Open(string p){return CreateFileW(p,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);}
        void Validate(SafeFileHandle h){if(exact)Check(ProtectedLaunchAcl(Security(h)),"protected launch directory ACL required");else TrustedAncestor(h,programFiles);}
        internal void Verify(){Check(SameId(identity,Inspect(handle,path,true,0)),"retained launch ancestor changed");Validate(handle);using(SafeFileHandle named=Open(path)){Check(SameId(identity,Inspect(named,path,true,0)),"named launch ancestor changed");Validate(named);}}
        public void Dispose(){handle.Dispose();}
    }
    sealed class FilePin : IDisposable {
        readonly string path;readonly int bound;readonly FI identity;
        internal readonly FileStream Stream;
        static SafeFileHandle Open(string p){return CreateFileW(p,0x80020080,1,IntPtr.Zero,3,0x00200080,IntPtr.Zero);}
        internal FilePin(string name,int max){path=name;bound=max;SafeFileHandle h=Open(path);
            try{identity=Inspect(h,path,false,bound);Check(ProtectedLaunchAcl(Security(h)),"protected artifact ACL required");Stream=new FileStream(h,FileAccess.Read);}catch{h.Dispose();throw;}}
        static string Hash(FileStream stream){stream.Position=0;string value;using(SHA256 sha=SHA256.Create())value=Hex(sha.ComputeHash(stream));stream.Position=0;return value;}
        internal void Verify(string expected){
            Check(SameId(identity,Inspect(Stream.SafeFileHandle,path,false,bound))&&ProtectedLaunchAcl(Security(Stream.SafeFileHandle)),"retained artifact pin changed");
            Check(Hash(Stream)==expected,"retained artifact hash changed");using(SafeFileHandle h=Open(path)){
                Check(SameId(identity,Inspect(h,path,false,bound))&&ProtectedLaunchAcl(Security(h)),"named artifact pin changed");
                using(FileStream fresh=new FileStream(h,FileAccess.Read))Check(Hash(fresh)==expected,"named artifact hash changed");}
        }
        public void Dispose(){Stream.Dispose();}
    }
    static byte[] ReadExact(FileStream f,int bound){
        Check(f.Length>0&&f.Length<=bound,"manifest size outside bound");byte[] b=new byte[(int)f.Length];int offset=0;
        while(offset<b.Length){int n=f.Read(b,offset,b.Length-offset);Check(n>0,"manifest short read");offset+=n;}
        Check(f.ReadByte()==-1,"manifest length changed");
        foreach(byte v in b)Check(v==10||(v>=32&&v<=126),"manifest must be strict ASCII LF");
        f.Position=0;return b;
    }
    internal static string[] ParsePins(byte[] bytes) {return ParsePurposePins(bytes,false);}
    internal static string[] ParseObs8Pins(byte[] bytes) {return ParsePurposePins(bytes,true);}
    static string[] ParsePurposePins(byte[] bytes,bool obs8) {
        Check(bytes!=null&&bytes.Length>0&&bytes.Length<=512,"manifest size outside bound");
        foreach(byte v in bytes)Check(v==10||(v>=32&&v<=126),"manifest must be strict ASCII LF");
        Match m=Regex.Match(Encoding.ASCII.GetString(bytes),
            @"\A"+(obs8?"AIOS_GOVERNOR_W3B_OBS8_V1":"AIOS_GOVERNOR_W3B_STAGE_ONLY_V2")+@"\nrun ([0-9a-f]{32})\nstage_control_sha256 ([0-9a-f]{64})\nfixture_sha256 ([0-9a-f]{64})\nbootstrap_sha256 ([0-9a-f]{64})\n\z");
        Check(m.Success&&m.Groups[1].Value!=new string('0',32)&&Digest(m.Groups[2].Value)&&Digest(m.Groups[3].Value)&&Digest(m.Groups[4].Value),"exact W3-B manifest required");
        return new[]{m.Groups[1].Value,m.Groups[2].Value,m.Groups[3].Value,m.Groups[4].Value};
    }
    internal static string[] ParseLifecycleActorPins(byte[] bytes){
        Check(bytes!=null&&bytes.Length>0&&bytes.Length<=512,"manifest size outside bound");foreach(byte v in bytes)Check(v==10||(v>=32&&v<=126),"manifest must be strict ASCII LF");
        Match m=Regex.Match(Encoding.ASCII.GetString(bytes),@"\AAIOS_GOVERNOR_W3B_LIFECYCLE_V1\nrun ([0-9a-f]{32})\nstage_control_sha256 ([0-9a-f]{64})\nlifecycle_control_sha256 ([0-9a-f]{64})\nfixture_sha256 ([0-9a-f]{64})\nbootstrap_sha256 ([0-9a-f]{64})\n\z");
        Check(m.Success&&m.Groups[1].Value!=new string('0',32),"exact lifecycle actor manifest required");
        var distinct=new HashSet<string>(StringComparer.Ordinal);for(int i=2;i<=5;i++)Check(Digest(m.Groups[i].Value)&&distinct.Add(m.Groups[i].Value),"distinct lifecycle artifact hash required");
        return new[]{m.Groups[1].Value,m.Groups[2].Value,m.Groups[3].Value,m.Groups[4].Value,m.Groups[5].Value};
    }
    FixtureW3BManifestV2(string expectedManifestHash,string expectedBootstrapHash,bool obs8,bool lifecycle=false,bool child=false){
        Check(!(obs8&&lifecycle)&&(!child||lifecycle),"one manifest purpose");IsObs8=obs8;IsLifecycleActor=lifecycle&&!child;IsLifecycleChild=lifecycle&&child;string prefix=lifecycle?LifecycleLaunchPrefix:(obs8?Obs8LaunchPrefix:LaunchPrefix);
        Check(Digest(expectedManifestHash)&&Digest(expectedBootstrapHash),"independent manifest and bootstrap digests required");
        string image=Assembly.GetExecutingAssembly().Location;
        Check(image==Path.GetFullPath(image)&&Regex.IsMatch(image,@"\A[A-Za-z]:\\")&&!image.Substring(2).Contains(":")&&
            new DriveInfo(Path.GetPathRoot(image)).DriveType==DriveType.Fixed&&new DriveInfo(Path.GetPathRoot(image)).DriveFormat=="NTFS","fixed local NTFS controller executable required");
        string directory=Path.GetDirectoryName(image),programFiles=ProgramFilesRoot();
        Check(Path.GetFileName(image)==(child?"lifecycle-control.exe":"stage-control.exe")&&String.Equals(Path.GetDirectoryName(directory),programFiles,StringComparison.Ordinal)&&Regex.IsMatch(Path.GetFileName(directory),@"\A"+prefix+@"[0-9a-f]{32}\z"),"exact run-scoped protected Program Files launch directory required");
        try{
            Stack<string> stack=new Stack<string>();for(DirectoryInfo d=new DirectoryInfo(directory);d!=null;d=d.Parent)stack.Push(d.FullName);
            while(stack.Count>0){string path=stack.Pop();directories.Add(new DirectoryPin(path,path==directory,path==programFiles));}
            VerifyDirectories();ExactLaunchSet(directory,IsLifecycleBundle);
            manifest=new FilePin(Path.Combine(directory,"approved-run.txt"),512);
            byte[] bytes=ReadExact(manifest.Stream,512);using(SHA256 sha=SHA256.Create())ManifestSha256=Hex(sha.ComputeHash(bytes));
            Check(ManifestSha256==expectedManifestHash,"reviewed manifest digest mismatch");string[] pins=lifecycle?ParseLifecycleActorPins(bytes):ParsePurposePins(bytes,obs8);
            Run=pins[0];ImageSha256=pins[1];FixtureSha256=pins[lifecycle?3:2];BootstrapSha256=pins[lifecycle?4:3];Image=child?Path.Combine(directory,"stage-control.exe"):image;BootstrapImage=Path.Combine(directory,"startup-bootstrap.exe");
            if(lifecycle){LifecycleControllerSha256=pins[2];LifecycleControllerImage=Path.Combine(directory,"lifecycle-control.exe");Check(ManifestSha256!=ImageSha256&&ManifestSha256!=FixtureSha256&&ManifestSha256!=BootstrapSha256&&ManifestSha256!=LifecycleControllerSha256,"distinct lifecycle manifest digest required");}
            Check(BootstrapSha256==expectedBootstrapHash&&Path.GetFileName(directory)==prefix+Run,"independent bootstrap/manifest run mismatch");
            // Dedicated read-only sibling lease (no create, delete or repair).
            // Legacy V2 manifests keep precisely their prior launch bundle.
            if(IsStageObservation||IsLifecycleChild){obs8Temp=lifecycle?LifecycleActorTempPath(programFiles,Run):Obs8TempPath(programFiles,Run);obs8TempPin=new DirectoryPin(obs8Temp,true,false);VerifyObs8Temp();}
            controllerImage=new FilePin(Image,64*1024*1024);fixtureImage=new FilePin(Path.Combine(directory,"fixture.exe"),4194304);bootstrapImage=new FilePin(BootstrapImage,4194304);if(lifecycle)lifecycleControllerImage=new FilePin(LifecycleControllerImage,64*1024*1024);Verify();
        }catch{Dispose();throw;}
    }
    void VerifyDirectories(){Check(!disposed&&directories.Count>0,"protected launch leases missing");foreach(DirectoryPin p in directories)p.Verify();}
    internal void Verify(){
        VerifyDirectories();VerifyObs8Temp();string directory=Path.GetDirectoryName(Image);ExactLaunchSet(directory,IsLifecycleBundle);
        manifest.Verify(ManifestSha256);controllerImage.Verify(ImageSha256);fixtureImage.Verify(FixtureSha256);bootstrapImage.Verify(BootstrapSha256);if(IsLifecycleBundle)lifecycleControllerImage.Verify(LifecycleControllerSha256);
        ExactLaunchSet(directory,IsLifecycleBundle);VerifyObs8Temp();VerifyDirectories();
    }
    internal static FixtureW3BManifestV2 Open(string manifestDigest,string bootstrapDigest){return new FixtureW3BManifestV2(manifestDigest,bootstrapDigest,false);}
    // Separate purpose and protected root; source-only until an approved entry exists.
    internal static FixtureW3BManifestV2 OpenObs8(string manifestDigest,string bootstrapDigest){return new FixtureW3BManifestV2(manifestDigest,bootstrapDigest,true);}
    internal static FixtureW3BManifestV2 OpenLifecycleActor(string manifestDigest,string bootstrapDigest){return new FixtureW3BManifestV2(manifestDigest,bootstrapDigest,false,true);}
    internal static FixtureW3BManifestV2 OpenLifecycleChild(string manifestDigest,string bootstrapDigest){return new FixtureW3BManifestV2(manifestDigest,bootstrapDigest,false,true,true);}
    public void Dispose(){if(disposed)return;disposed=true;
        if(lifecycleControllerImage!=null)lifecycleControllerImage.Dispose();
        if(obs8TempPin!=null)obs8TempPin.Dispose();
        if(bootstrapImage!=null)bootstrapImage.Dispose();if(fixtureImage!=null)fixtureImage.Dispose();if(controllerImage!=null)controllerImage.Dispose();if(manifest!=null)manifest.Dispose();
        for(int i=directories.Count-1;i>=0;i--)directories[i].Dispose();directories.Clear();
    }
}
