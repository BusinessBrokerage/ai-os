// W3-A-only protected manifest, adapted from the reviewed W2 manifest.
// Separate two-file account-only launch bundle. No staging or native operation.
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

internal sealed class FixtureW3AManifest : IDisposable {
    [StructLayout(LayoutKind.Sequential)] struct FT {public uint low,high;}
    [StructLayout(LayoutKind.Sequential)] struct FI {public uint attrs;public FT create,access,write;public uint volume,high,low,links,indexHigh,indexLow;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    static extern bool GetFileInformationByHandle(SafeFileHandle h,out FI i);
    [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,uint kind,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
    [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
    [DllImport("shell32.dll")] static extern int SHGetKnownFolderPath(ref Guid folder,uint flags,IntPtr token,out IntPtr path);
    const string BA="S-1-5-32-544", SY="S-1-5-18", BU="S-1-5-32-545", AU="S-1-5-11", TI="S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";
    const string LaunchPrefix="AIOSGovernorW3A-";
    readonly List<SafeFileHandle> directories=new List<SafeFileHandle>();
    FileStream manifest,accountImage;
    internal readonly string Run,ImageSha256,ManifestSha256,Image;
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static void Native(bool ok){if(!ok)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static bool Digest(string s){return s!=null&&Regex.IsMatch(s,@"\A[0-9a-f]{64}\z");}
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
            uint unsafeMask=0x500d0040u|(programFiles?0x00000116u:0u);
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
                String.Equals(Path.GetDirectoryName(value),Path.GetPathRoot(value),StringComparison.OrdinalIgnoreCase),"canonical direct system Program Files required");
            return value;
        }finally{Marshal.FreeCoTaskMem(path);}
    }
    static void ExactLaunchSet(string directory){
        string[] paths=Directory.GetFileSystemEntries(directory);Check(paths.Length==2,"launch directory contains extra or missing sidecars");
        HashSet<string> expected=new HashSet<string>(new[]{"account-control.exe","approved-run.txt"},StringComparer.Ordinal);
        foreach(string path in paths)Check(expected.Remove(Path.GetFileName(path)),"unexpected launch sidecar");
        Check(expected.Count==0,"launch artifact missing");
    }
    static FileStream LockFile(string path,int bound){
        SafeFileHandle h=CreateFileW(path,0x80000000,1,IntPtr.Zero,3,0x00200080,IntPtr.Zero);
        try{
            FI info;Native(!h.IsInvalid);Native(GetFileInformationByHandle(h,out info));
            Check((info.attrs&0x410)==0&&info.links==1&&info.high==0&&info.low>0&&info.low<=(uint)bound,"direct bounded single-link artifact required");
            Check(ProtectedLaunchAcl(Security(h)),"artifact ACL must be protected administrator-owned read-only to normal users");
            return new FileStream(h,FileAccess.Read);
        }catch{h.Dispose();throw;}
    }
    static byte[] ReadExact(FileStream f,int bound){
        Check(f.Length>0&&f.Length<=bound,"manifest size outside bound");byte[] b=new byte[(int)f.Length];int offset=0;
        while(offset<b.Length){int n=f.Read(b,offset,b.Length-offset);Check(n>0,"manifest short read");offset+=n;}
        Check(f.ReadByte()==-1,"manifest length changed");
        foreach(byte v in b)Check(v==10||(v>=32&&v<=126),"manifest must be strict ASCII LF");
        f.Position=0;return b;
    }
    internal static string[] ParsePins(byte[] bytes) {
        Check(bytes!=null&&bytes.Length>0&&bytes.Length<=512,"manifest size outside bound");
        foreach(byte v in bytes)Check(v==10||(v>=32&&v<=126),"manifest must be strict ASCII LF");
        Match m=Regex.Match(Encoding.ASCII.GetString(bytes),
            @"\AAIOS_GOVERNOR_W3A_ACCOUNT_ONLY_V1\nrun ([0-9a-f]{32})\naccount_control_sha256 ([0-9a-f]{64})\n\z");
        Check(m.Success&&m.Groups[1].Value!=new string('0',32),"exact W3-A manifest required");
        return new[]{m.Groups[1].Value,m.Groups[2].Value};
    }
    FixtureW3AManifest(string expectedManifestHash){
        Check(Digest(expectedManifestHash),"independent manifest digest required in both roles");
        string image=Assembly.GetExecutingAssembly().Location;
        Check(image==Path.GetFullPath(image)&&Regex.IsMatch(image,@"\A[A-Za-z]:\\")&&!image.Substring(2).Contains(":")&&
            String.Equals(Path.GetExtension(image),".exe",StringComparison.OrdinalIgnoreCase)&&new DriveInfo(Path.GetPathRoot(image)).DriveType==DriveType.Fixed&&
            new DriveInfo(Path.GetPathRoot(image)).DriveFormat=="NTFS","fixed local NTFS controller executable required");
        string directory=Path.GetDirectoryName(image),programFiles=ProgramFilesRoot();
        Check(Path.GetFileName(image)=="account-control.exe"&&String.Equals(Path.GetDirectoryName(directory),programFiles,StringComparison.OrdinalIgnoreCase)&&Regex.IsMatch(Path.GetFileName(directory),@"\AAIOSGovernorW3A-[0-9a-f]{32}\z"),"exact run-scoped protected Program Files launch directory required");
        try{
            Stack<string> stack=new Stack<string>();
            for(DirectoryInfo d=new DirectoryInfo(directory);d!=null;d=d.Parent)stack.Push(d.FullName);
            while(stack.Count>0){
                string path=stack.Pop();
                SafeFileHandle h=CreateFileW(path,0x20080,3,IntPtr.Zero,3,0x02200000,IntPtr.Zero);
                try{FI info;Native(!h.IsInvalid);Native(GetFileInformationByHandle(h,out info));Check((info.attrs&0x410)==0x10,"non-reparse manifest ancestor required");
                    if(String.Equals(path,directory,StringComparison.OrdinalIgnoreCase))Check(ProtectedLaunchAcl(Security(h)),"protected launch directory ACL required");
                    else TrustedAncestor(h,String.Equals(path,programFiles,StringComparison.OrdinalIgnoreCase));directories.Add(h);}
                catch{h.Dispose();throw;}
            }
            // Fixed sibling; neither role accepts arbitrary manifest/artifact
            // paths. Normal parent retains these leases across UAC and exit.
            ExactLaunchSet(directory);
            manifest=LockFile(Path.Combine(directory,"approved-run.txt"),512);
            byte[] bytes=ReadExact(manifest,512);
            using(SHA256 sha=SHA256.Create())ManifestSha256=Hex(sha.ComputeHash(bytes));
            Check(ManifestSha256==expectedManifestHash,"reviewed manifest digest mismatch");
            string[] pins=ParsePins(bytes);
            Run=pins[0];ImageSha256=pins[1];Image=image;
            Check(Path.GetFileName(directory)==LaunchPrefix+Run,"launch directory differs from manifest run");
            accountImage=LockFile(image,64*1024*1024);
            using(SHA256 sha=SHA256.Create())Check(Hex(sha.ComputeHash(accountImage))==ImageSha256,"reviewed account-control image mismatch");
            accountImage.Position=0;
            ExactLaunchSet(directory);
        }catch{Dispose();throw;}
    }
    internal static FixtureW3AManifest Open(string digest){return new FixtureW3AManifest(digest);}
    public void Dispose(){
        if(accountImage!=null){accountImage.Dispose();accountImage=null;}
        if(manifest!=null){manifest.Dispose();manifest=null;}
        for(int i=directories.Count-1;i>=0;i--)directories[i].Dispose();directories.Clear();
    }
}
