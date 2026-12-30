// Source-only draft: independent admin-only recovery journal root and archive.
// No entry point. Never delete an incomplete journal; no account/service API
// except read-only local account absence observation during explicit archive.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

public sealed class RecoveryRootDraft : IDisposable {
    const string DirAcl="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const string FileAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    const uint ReadAttributes=0x20080, ReadData=0x80020080, DeleteAccess=0x10000;
    const uint Direct=0x00200000, Backup=0x02000000, WriteThrough=0x80000000;
    static readonly IntPtr Invalid=new IntPtr(-1);
    static readonly UTF8Encoding Utf8=new UTF8Encoding(false,true);
    static readonly object ArchiveIssueKey=new object();
    static readonly string[] Order={"account-intent","account-added","account-pinned","launch-intent","launch-pinned","process-cleaned","account-remove-intent","account-removed"};
    [StructLayout(LayoutKind.Sequential)] struct FT{public uint low,high;}
    [StructLayout(LayoutKind.Sequential)] struct FileInfoNative{public uint attributes;public FT create,access,write;public uint volume,sizeHigh,sizeLow,links,indexHigh,indexLow;}
    [StructLayout(LayoutKind.Sequential)] struct SA{public int size;public IntPtr sd;public int inherit;}
    [StructLayout(LayoutKind.Sequential)] struct Disposition{[MarshalAs(UnmanagedType.U1)]public bool delete;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CreateDirectoryW(string path,ref SA sa);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr CreateFileW(string path,uint access,uint share,IntPtr sa,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,EntryPoint="CreateFileW",SetLastError=true)]static extern IntPtr CreateFileWithSecurity(string path,uint access,uint share,ref SA sa,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(IntPtr h,out FileInfoNative info);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetFileInformationByHandle(IntPtr h,int kind,ref Disposition info,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern uint GetFileAttributesW(string path);
    [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s,uint version,out IntPtr sd,out uint size);
    [DllImport("advapi32.dll")]static extern uint GetSecurityInfo(IntPtr handle,uint kind,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")]static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("netapi32.dll",CharSet=CharSet.Unicode)]static extern uint NetUserGetInfo(string server,string user,uint level,out IntPtr buffer);
    [DllImport("netapi32.dll")]static extern uint NetApiBufferFree(IntPtr buffer);
    readonly string run,root,identity;IntPtr retained;bool archived,sourceRemoved;
    public string JournalIdentity{get{return identity;}} public bool SourceRemoved{get{return sourceRemoved;}}
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static bool Run(string s){return s!=null&&Regex.IsMatch(s,"\\A[0-9a-f]{32}\\z");}
    static void Authorize(string run){Check(Run(run)&&Environment.GetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE")==run,"explicit fixture journal run required");using(WindowsIdentity id=WindowsIdentity.GetCurrent())Check(new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator),"reviewed elevated controller required");}
    static string FixedRoot(string run,bool evidence){Check(Run(run),"invalid run");string common=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);Check(Regex.IsMatch(common,"\\A[A-Za-z]:\\\\")&&!common.StartsWith(@"\\"),"invalid local data root");for(DirectoryInfo d=new DirectoryInfo(common);d!=null;d=d.Parent)Check((d.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))==FileAttributes.Directory,"unsafe data root ancestor");return Path.Combine(common,(evidence?"AIOSGovernorAccountEvidence-":"AIOSGovernorAccountJournal-")+run);}
    static string Id(IntPtr h,bool directory){FileInfoNative f;Check(GetFileInformationByHandle(h,out f)&&(f.attributes&0x400)==0&&((f.attributes&0x10)!=0)==directory&&(directory||f.links==1),"direct object identity unavailable");ulong index=((ulong)f.indexHigh<<32)|f.indexLow;Check(index!=0,"file index unavailable");return f.volume.ToString("x8",CultureInfo.InvariantCulture)+":"+index.ToString("x16",CultureInfo.InvariantCulture);}
    static string Ace(GenericAce a){byte[] b=new byte[a.BinaryLength];a.GetBinaryForm(b,0);return Convert.ToBase64String(b);}
    static void Acl(IntPtr h,string expected){IntPtr sd;Check(GetSecurityInfo(h,1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd)==0&&sd!=IntPtr.Zero,"object ACL unavailable");try{uint count=GetSecurityDescriptorLength(sd);Check(count>0&&count<=65536,"ACL size invalid");byte[] b=new byte[count];Marshal.Copy(sd,b,0,b.Length);RawSecurityDescriptor a=new RawSecurityDescriptor(b,0),e=new RawSecurityDescriptor(expected);Check(a.Owner!=null&&a.Owner.Equals(e.Owner)&&(a.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0&&a.DiscretionaryAcl!=null&&a.DiscretionaryAcl.Count==e.DiscretionaryAcl.Count,"owner/DACL mismatch");List<string> x=new List<string>(),y=new List<string>();foreach(GenericAce ace in a.DiscretionaryAcl)x.Add(Ace(ace));foreach(GenericAce ace in e.DiscretionaryAcl)y.Add(Ace(ace));x.Sort(StringComparer.Ordinal);y.Sort(StringComparer.Ordinal);Check(String.Join("|",x.ToArray())==String.Join("|",y.ToArray()),"exact DACL mismatch");}finally{LocalFree(sd);}}
    static IntPtr Open(string path,bool directory,uint access,uint share){IntPtr h=CreateFileW(path,access,share,IntPtr.Zero,3,Direct|(directory?Backup:0),IntPtr.Zero);Check(h!=Invalid&&h!=IntPtr.Zero,"direct object open failed");try{Id(h,directory);Acl(h,directory?DirAcl:FileAcl);return h;}catch{CloseHandle(h);throw;}}
    static void NewDirectory(string path){IntPtr sd;uint size;Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(DirAcl,1,out sd,out size),"directory descriptor unavailable");try{SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};Check(CreateDirectoryW(path,ref sa),"exclusive directory creation failed");}finally{LocalFree(sd);}}
    RecoveryRootDraft(string r,string p,IntPtr h){run=r;root=p;retained=h;identity=Id(h,true);}
    public static RecoveryRootDraft Create(string run){Authorize(run);string path=FixedRoot(run,false);NewDirectory(path);IntPtr h=Open(path,true,ReadAttributes,3);try{Check(Directory.GetFileSystemEntries(path).Length==0,"unexpected new journal contents");RecoveryRootDraft result=new RecoveryRootDraft(run,path,h);Check(result.identity==DisposableDeniedAccount.ObserveJournalIdentity(run),"account journal API pin mismatch");return result;}catch{CloseHandle(h);throw;}}
    void CheckRoot(){Check(retained!=IntPtr.Zero&&Id(retained,true)==identity,"retained journal root unavailable");Acl(retained,DirAcl);IntPtr named=Open(root,true,ReadAttributes,3);try{Check(Id(named,true)==identity,"journal path changed");}finally{CloseHandle(named);}}
    sealed class Receipt{public string State,Sid,Identity,Hash;public uint Pid;public ulong Birth;public byte[] Bytes;}
    static string Digest(byte[] bytes){using(SHA256 h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
    static byte[] ReadBounded(FileStream f,int bound=4096){Check(f.Length>0&&f.Length<=bound,"receipt size invalid");byte[] b=new byte[(int)f.Length];int n=0;while(n<b.Length){int got=f.Read(b,n,b.Length-n);Check(got>0,"receipt short read");n+=got;}Check(f.ReadByte()==-1,"receipt grew during read");return b;}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    Receipt Parse(string state,byte[] data,string fileId,string expectedSid,uint controllerPid,ulong controllerBirth){
        string name="AGF"+run.Substring(0,16),comment="AIOS disposable fixture "+run;
        string prefix="{\"schema\":1,\"run\":\""+run+"\",\"name\":\""+name+"\",\"comment\":\""+comment+"\",\"machine\":\""+Environment.MachineName+"\",\"journal_identity\":\""+identity+"\",\"controller_pid\":"+N(controllerPid)+",\"controller_birth_filetime\":"+N(controllerBirth)+",\"state\":\""+state+"\",\"sid\":";
        Match m=Regex.Match(Utf8.GetString(data),"\\A"+Regex.Escape(prefix)+"(null|\""+Regex.Escape(expectedSid)+"\"),\"pid\":(0|[1-9][0-9]{0,9}),\"birth_filetime\":(0|[1-9][0-9]{0,19}),\"authorizes_dispatch\":false\\}\\n\\z");uint pid=0;ulong birth=0;Check(m.Success&&UInt32.TryParse(m.Groups[2].Value,NumberStyles.None,CultureInfo.InvariantCulture,out pid)&&UInt64.TryParse(m.Groups[3].Value,NumberStyles.None,CultureInfo.InvariantCulture,out birth),"receipt schema/pin mismatch");
        return new Receipt{State=state,Sid=m.Groups[1].Value=="null"?null:expectedSid,Pid=pid,Birth=birth,Bytes=data,Identity=fileId,Hash=Digest(data)};
    }
    List<Receipt> Complete(string expectedSid,uint controllerPid,ulong controllerBirth,uint deniedPid,ulong deniedBirth){
        CheckRoot();Check(controllerPid>0&&controllerBirth>0&&(deniedPid==0)==(deniedBirth==0)&&expectedSid!=null&&expectedSid.Length<=80&&Regex.IsMatch(expectedSid,"\\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\\z"),"independent receipt pins required");
        string[] names=Directory.GetFileSystemEntries(root);Check(names.Length>=6&&names.Length<=Order.Length,"incomplete or unexpected journal");HashSet<string> set=new HashSet<string>(StringComparer.Ordinal);foreach(string p in names)Check(set.Add(Path.GetFileName(p)),"duplicate journal entry");List<Receipt> list=new List<Receipt>();Receipt prev=null;
        foreach(string state in Order){string filename=state+".json";if(!set.Remove(filename))continue;IntPtr h=Open(Path.Combine(root,filename),false,ReadData,1);using(FileStream f=new FileStream(new SafeFileHandle(h,true),FileAccess.Read)){Receipt r=Parse(state,ReadBounded(f),Id(h,false),expectedSid,controllerPid,controllerBirth);Check(DisposableDeniedAccount.ValidReceiptTransition(prev==null?null:prev.State,prev==null?null:prev.Sid,prev==null?0:prev.Pid,prev==null?0:prev.Birth,r.State,r.Sid,r.Pid,r.Birth),"invalid journal state sequence");list.Add(r);prev=r;}}
        Check(set.Count==0&&prev!=null&&prev.State=="account-removed"&&prev.Pid==deniedPid&&prev.Birth==deniedBirth,"journal removal or process pin incomplete");
        if(deniedPid!=0)Check(list.Exists(r=>r.State=="launch-pinned"&&r.Pid==deniedPid&&r.Birth==deniedBirth),"owned launch evidence missing");
        else{
            Check(list.Count==6,"account-only archive requires six exact receipts");
            for(int i=0;i<list.Count;i++){
                Receipt r=list[i];
                Check(DisposableDeniedAccount.ValidAccountOnlyReceiptAt(i,expectedSid,r.State,r.Sid,r.Pid,r.Birth),"account-only archive forbids launch attempt");
            }
        }
        return list;
    }
    static void AccountAbsent(string run){IntPtr b;uint rc=NetUserGetInfo(null,"AGF"+run.Substring(0,16),1,out b);if(b!=IntPtr.Zero)NetApiBufferFree(b);Check(rc==2221,"local fixture account absence unknown or false");}
    static string WriteNew(string path,byte[] bytes){Check(bytes.Length>0&&bytes.Length<=16384,"archive size invalid");IntPtr sd;uint size;Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(FileAcl,1,out sd,out size),"archive file ACL unavailable");try{SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};IntPtr h=CreateFileWithSecurity(path,0xc0020080,1,ref sa,1,Direct|WriteThrough,IntPtr.Zero);Check(h!=Invalid&&h!=IntPtr.Zero,"exclusive archive file creation failed");using(FileStream f=new FileStream(new SafeFileHandle(h,true),FileAccess.ReadWrite)){Acl(h,FileAcl);string id=Id(h,false);f.Write(bytes,0,bytes.Length);f.Flush(true);f.Position=0;byte[] check=new byte[bytes.Length];int n=0;while(n<check.Length){int got=f.Read(check,n,check.Length-n);Check(got>0,"archive readback failed");n+=got;}Check(f.ReadByte()==-1&&Digest(check)==Digest(bytes),"archive readback mismatch");return id;}}finally{LocalFree(sd);}}
    static void RequireAbsent(string path){uint attrs=GetFileAttributesW(path);int error=Marshal.GetLastWin32Error();Check(attrs==UInt32.MaxValue&&error==2,"source object absence unverified");}
    static void VerifyArchiveFile(string path,string expectedId,string expectedHash){IntPtr h=Open(path,false,ReadData,1);using(FileStream f=new FileStream(new SafeFileHandle(h,true),FileAccess.Read))Check(Id(h,false)==expectedId&&Digest(ReadBounded(f,16384))==expectedHash,"archive object changed");}
    static void RemovePinnedFile(string path,Receipt r){IntPtr h=Open(path,false,ReadData|DeleteAccess,3);using(FileStream f=new FileStream(new SafeFileHandle(h,true),FileAccess.Read)){Check(Id(h,false)==r.Identity&&Digest(ReadBounded(f))==r.Hash,"source receipt changed before cleanup");Disposition d=new Disposition{delete=true};Check(SetFileInformationByHandle(h,4,ref d,(uint)Marshal.SizeOf(typeof(Disposition))),"pinned receipt delete failed");}RequireAbsent(path);}
    // Created only after exact source cleanup. Private cloned pins cannot be
    // replaced by caller-supplied path strings or manifest contents.
    public sealed class VerifiedAccountArchive {
        readonly string run,journalPath,archiveId,manifestId,deniedSid;
        readonly uint controllerPid,deniedPid;readonly ulong controllerBirth,deniedBirth;
        readonly string[] names,ids,hashes;
        public readonly string PathName,ManifestHash;
        private VerifiedAccountArchive(string r,string source,string archive,string rootId,string manifestFileId,string manifestHash,
            string[] receiptNames,string[] receiptIds,string[] receiptHashes,string sid,uint cp,ulong cb,uint dp,ulong db){
            run=r;journalPath=source;PathName=archive;archiveId=rootId;manifestId=manifestFileId;ManifestHash=manifestHash;
            names=(string[])receiptNames.Clone();ids=(string[])receiptIds.Clone();hashes=(string[])receiptHashes.Clone();deniedSid=sid;controllerPid=cp;controllerBirth=cb;deniedPid=dp;deniedBirth=db;
        }
        internal static VerifiedAccountArchive Issue(object key,string r,string source,string archive,string rootId,string manifestFileId,string manifestHash,string[] receiptNames,string[] receiptIds,string[] receiptHashes,string sid,uint cp,ulong cb,uint dp,ulong db){
            Check(Object.ReferenceEquals(key,ArchiveIssueKey),"archive token not issued by verified cleanup");
            return new VerifiedAccountArchive(r,source,archive,rootId,manifestFileId,manifestHash,receiptNames,receiptIds,receiptHashes,sid,cp,cb,dp,db);
        }
        void ExactInventory(){
            string[] entries=Directory.GetFileSystemEntries(PathName);
            HashSet<string> expected=new HashSet<string>(names,StringComparer.Ordinal);
            Check(expected.Count==names.Length&&expected.Add("archive-manifest.json")&&entries.Length==expected.Count,"archive inventory size changed");
            foreach(string path in entries)Check(expected.Remove(Path.GetFileName(path)),"unexpected archive object");
            Check(expected.Count==0,"archive objects missing");
        }
        internal static bool MatchesPins(string actualRun,string actualSid,uint actualCp,ulong actualCb,uint actualDp,ulong actualDb,string expectedRun,string expectedSid,uint expectedCp,ulong expectedCb,uint expectedDp,ulong expectedDb){
            return Run(actualRun)&&actualRun==expectedRun&&actualSid!=null&&actualSid==expectedSid&&actualCp!=0&&actualCb!=0&&actualDp!=0&&actualDb!=0&&actualCp==expectedCp&&actualCb==expectedCb&&actualDp==expectedDp&&actualDb==expectedDb;
        }
        public void VerifyFor(string expectedRun,string expectedSid,uint expectedCp,ulong expectedCb,uint expectedDp,ulong expectedDb){
            Check(MatchesPins(run,deniedSid,controllerPid,controllerBirth,deniedPid,deniedBirth,expectedRun,expectedSid,expectedCp,expectedCb,expectedDp,expectedDb),"cross-archive run/process pins differ");
            Verify();
        }
        public void VerifyAccountOnlyFor(string expectedRun,string expectedSid,uint expectedCp,ulong expectedCb){
            // W3-A is a strictly account-only archive, not a failed/aborted
            // process launch with zero PID. Preserve the separate W4 verifier.
            Check(Run(run)&&run==expectedRun&&deniedSid!=null&&deniedSid==expectedSid&&controllerPid!=0&&controllerBirth!=0&&
                controllerPid==expectedCp&&controllerBirth==expectedCb&&deniedPid==0&&deniedBirth==0,"account-only run/controller/account pins differ");
            string[] canonical={"account-intent.json","account-added.json","account-pinned.json","process-cleaned.json","account-remove-intent.json","account-removed.json"};
            Check(names.Length==canonical.Length,"account-only archive receipt count differs");
            for(int i=0;i<canonical.Length;i++)Check(names[i]==canonical[i],"account-only archive receipt order differs");
            Verify();
        }
        public void Verify(){
            // Read-only independent re-open. No mutable fixture opt-in needed;
            // original archive requires an elevated reviewed controller.
            using(WindowsIdentity current=WindowsIdentity.GetCurrent())
                Check(new WindowsPrincipal(current).IsInRole(WindowsBuiltInRole.Administrator),"archive verification requires administrator");
            Check(PathName==FixedRoot(run,true)&&journalPath==FixedRoot(run,false)&&names.Length==ids.Length&&names.Length==hashes.Length,"archive pin shape invalid");
            AccountAbsent(run);RequireAbsent(journalPath);
            IntPtr archive=Open(PathName,true,ReadAttributes,3);
            List<FileStream> leases=new List<FileStream>();
            try{
                Check(Id(archive,true)==archiveId,"archive root changed");ExactInventory();
                for(int i=0;i<=names.Length;i++){
                    string name=i==names.Length?"archive-manifest.json":names[i];
                    string id=i==names.Length?manifestId:ids[i],hash=i==names.Length?ManifestHash:hashes[i];
                    Check(Regex.IsMatch(name,@"\A[a-z0-9.-]{1,48}\z"),"invalid pinned archive filename");
                    IntPtr h=Open(Path.Combine(PathName,name),false,ReadData,1);
                    FileStream f=new FileStream(new SafeFileHandle(h,true),FileAccess.Read);
                    leases.Add(f);
                    Check(Id(h,false)==id&&Digest(ReadBounded(f,16384))==hash,"archive file identity/content changed");
                }
                // Held read leases prevent write/delete during revalidation.
                Acl(archive,DirAcl);Check(Id(archive,true)==archiveId,"archive root changed");ExactInventory();
                AccountAbsent(run);RequireAbsent(journalPath);
            }finally{foreach(FileStream f in leases)f.Dispose();CloseHandle(archive);}
        }
    }
    public VerifiedAccountArchive ArchiveCompleteAndCleanup(string expectedSid,uint controllerPid,ulong controllerBirth,uint deniedPid,ulong deniedBirth){
        // Explicit call only after the external controller has independently
        // established account/job/service cleanup. Self receipts do not prove it.
        Authorize(run);Check(!archived&&!sourceRemoved,"archive already attempted");List<Receipt> list=Complete(expectedSid,controllerPid,controllerBirth,deniedPid,deniedBirth);AccountAbsent(run);string evidence=FixedRoot(run,true);NewDirectory(evidence);IntPtr archive=Open(evidence,true,ReadAttributes,3);archived=true;
        try{string archiveId=Id(archive,true);Dictionary<string,string> archiveIds=new Dictionary<string,string>();StringBuilder manifest=new StringBuilder("{\"schema\":1,\"run\":\""+run+"\",\"journal_identity\":\""+identity+"\",\"archive_identity\":\""+archiveId+"\",\"receipts\":[");bool first=true;foreach(Receipt r in list){string archiveFileId=WriteNew(Path.Combine(evidence,r.State+".json"),r.Bytes);archiveIds.Add(r.State,archiveFileId);if(!first)manifest.Append(',');first=false;manifest.Append("{\"state\":\""+r.State+"\",\"source_id\":\""+r.Identity+"\",\"archive_id\":\""+archiveFileId+"\",\"sha256\":\""+r.Hash+"\"}");}manifest.Append("],\"decision\":\"HOLD\",\"authorizes_dispatch\":false}\n");byte[] manifestBytes=Utf8.GetBytes(manifest.ToString());string manifestId=WriteNew(Path.Combine(evidence,"archive-manifest.json"),manifestBytes);Check(Id(archive,true)==archiveId,"archive root changed");Acl(archive,DirAcl);foreach(Receipt r in list)VerifyArchiveFile(Path.Combine(evidence,r.State+".json"),archiveIds[r.State],r.Hash);VerifyArchiveFile(Path.Combine(evidence,"archive-manifest.json"),manifestId,Digest(manifestBytes));Check(Directory.GetFileSystemEntries(evidence).Length==list.Count+1,"archive file set changed");
            // Revalidate complete source sequence before any deletion. Copies
            // have already been read back and retained under protected ACLs.
            List<Receipt> again=Complete(expectedSid,controllerPid,controllerBirth,deniedPid,deniedBirth);Check(again.Count==list.Count,"journal changed after archive");for(int i=0;i<list.Count;i++)Check(list[i].Identity==again[i].Identity&&list[i].Hash==again[i].Hash,"journal changed after archive");AccountAbsent(run);
            foreach(Receipt r in list)RemovePinnedFile(Path.Combine(root,r.State+".json"),r);
            Check(Directory.GetFileSystemEntries(root).Length==0,"source contains unknown objects");CloseHandle(retained);retained=IntPtr.Zero;IntPtr h=Open(root,true,ReadAttributes|DeleteAccess,3);try{Check(Id(h,true)==identity&&Directory.GetFileSystemEntries(root).Length==0,"source root changed before cleanup");Disposition d=new Disposition{delete=true};Check(SetFileInformationByHandle(h,4,ref d,(uint)Marshal.SizeOf(typeof(Disposition))),"pinned source root delete failed");}finally{CloseHandle(h);}RequireAbsent(root);sourceRemoved=true;string[] names=new string[list.Count],ids=new string[list.Count],hashes=new string[list.Count];for(int i=0;i<list.Count;i++){names[i]=list[i].State+".json";ids[i]=archiveIds[list[i].State];hashes[i]=list[i].Hash;}VerifiedAccountArchive token=VerifiedAccountArchive.Issue(ArchiveIssueKey,run,root,evidence,archiveId,manifestId,Digest(manifestBytes),names,ids,hashes,expectedSid,controllerPid,controllerBirth,deniedPid,deniedBirth);token.Verify();return token;
        }finally{CloseHandle(archive);}
    }
    public void Dispose(){if(retained!=IntPtr.Zero){CloseHandle(retained);retained=IntPtr.Zero;}}
}
