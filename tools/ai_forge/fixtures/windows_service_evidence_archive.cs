// Source-only outer service/control evidence archive candidate. No Main, SCM
// mutation, account removal, process launch, or fixture dispatch. Existing
// control owns source retention/deletion; this class only archives exact bytes
// and independently observes service/pipe/protected-store absence before removal.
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

internal static class ServiceEvidenceArchiveDraft {
    const string DirAcl="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    const string FileAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    static readonly IntPtr Invalid=new IntPtr(-1);
    static readonly string[] Required={"positive-handoff.txt","pin-before.txt","pin-after.txt","service-ready.json","service-store.json","service-before.json","service-after.json","service-exchanges-complete.json","service-cleanup.json"};
    [StructLayout(LayoutKind.Sequential)]struct FT{public uint low,high;}
    [StructLayout(LayoutKind.Sequential)]struct FI{public uint attributes;public FT create,access,write;public uint volume,sizeHigh,sizeLow,links,indexHigh,indexLow;}
    [StructLayout(LayoutKind.Sequential)]struct SA{public int size;public IntPtr sd;public int inherit;}
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr OpenSCManagerW(string machine,string database,uint access);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr OpenServiceW(IntPtr scm,string service,uint access);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool CloseServiceHandle(IntPtr h);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool WaitNamedPipeW(string name,uint timeout);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern uint GetFileAttributesW(string path);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool CreateDirectoryW(string path,ref SA sa);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern IntPtr CreateFileW(string path,uint access,uint share,IntPtr sa,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,EntryPoint="CreateFileW",SetLastError=true)]static extern IntPtr CreateFileSecure(string path,uint access,uint share,ref SA sa,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(IntPtr h,out FI info);
    [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text,uint version,out IntPtr sd,out uint size);
    [DllImport("advapi32.dll")]static extern uint GetSecurityInfo(IntPtr handle,uint kind,uint info,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")]static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    static void Check(bool ok,string reason){if(!ok)throw new InvalidOperationException(reason);}
    static bool Run(string s){return s!=null&&Regex.IsMatch(s,"\\A[0-9a-f]{32}\\z");}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static string Hash(byte[] bytes){using(SHA256 h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();}
    static byte[] Bytes(string value,int bound){Check(value!=null&&value.Length>0&&value.Length<=bound,"evidence size invalid");foreach(char c in value)Check(c<=127,"non-ASCII evidence rejected");return Encoding.ASCII.GetBytes(value);}
    static string CommonRoot(){string path=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);Check(Regex.IsMatch(path,"\\A[A-Za-z]:\\\\")&&!path.StartsWith(@"\\"),"invalid local data path");for(DirectoryInfo d=new DirectoryInfo(path);d!=null;d=d.Parent)Check((d.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))==FileAttributes.Directory,"unsafe data root ancestor");return path;}
    internal static string AbsenceTarget(string commonRoot,string run,bool stageRemoved){
        Check(Run(run),"invalid absence run pin");
        string root=Path.Combine(commonRoot,"AIOSGovernorFixture-"+run);
        return stageRemoved?root:Path.Combine(root,"protected");
    }
    internal static bool IsExactAbsence(uint attrs,int error){return attrs==UInt32.MaxValue&&error==2;}
    static void RequireAbsence(string run,bool stageRemoved=false){
        Check(Run(run),"invalid absence run pin");IntPtr scm=OpenSCManagerW(null,null,1);Check(scm!=IntPtr.Zero,"SCM unavailable");try{IntPtr service=OpenServiceW(scm,"AIOSGovernorFixture-"+run,4);if(service!=IntPtr.Zero){CloseServiceHandle(service);throw new InvalidOperationException("fixture service still registered");}Check(Marshal.GetLastWin32Error()==1060,"exact SCM service absence unverified");}finally{CloseServiceHandle(scm);}
        Check(!WaitNamedPipeW(@"\\.\pipe\aios-governor-service-"+run,1)&&Marshal.GetLastWin32Error()==2,"exact pipe absence unverified");
        string absentPath=AbsenceTarget(CommonRoot(),run,stageRemoved);uint attrs=GetFileAttributesW(absentPath);int err=Marshal.GetLastWin32Error();Check(IsExactAbsence(attrs,err),stageRemoved?"fixture stage absence unverified":"protected store absence unverified");
    }
    static string Identity(IntPtr handle,bool directory){FI f;Check(GetFileInformationByHandle(handle,out f)&&(f.attributes&0x400)==0&&((f.attributes&0x10)!=0)==directory&&(directory||f.links==1),"direct archive object unavailable");ulong index=((ulong)f.indexHigh<<32)|f.indexLow;Check(index!=0,"archive object identity unavailable");return f.volume.ToString("x8",CultureInfo.InvariantCulture)+":"+index.ToString("x16",CultureInfo.InvariantCulture)+":"+(((ulong)f.create.high<<32)|f.create.low).ToString("x16",CultureInfo.InvariantCulture);}
    static string Ace(GenericAce ace){byte[] b=new byte[ace.BinaryLength];ace.GetBinaryForm(b,0);return Convert.ToBase64String(b);}
    static void Acl(IntPtr handle,string expected){IntPtr sd;Check(GetSecurityInfo(handle,1,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd)==0&&sd!=IntPtr.Zero,"archive ACL unavailable");try{uint count=GetSecurityDescriptorLength(sd);Check(count>0&&count<=65536,"archive ACL size invalid");byte[] b=new byte[count];Marshal.Copy(sd,b,0,b.Length);RawSecurityDescriptor a=new RawSecurityDescriptor(b,0),e=new RawSecurityDescriptor(expected);Check(a.Owner!=null&&a.Owner.Equals(e.Owner)&&(a.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0&&a.DiscretionaryAcl!=null&&a.DiscretionaryAcl.Count==e.DiscretionaryAcl.Count,"archive owner/DACL mismatch");List<string> x=new List<string>(),y=new List<string>();foreach(GenericAce ace in a.DiscretionaryAcl)x.Add(Ace(ace));foreach(GenericAce ace in e.DiscretionaryAcl)y.Add(Ace(ace));x.Sort(StringComparer.Ordinal);y.Sort(StringComparer.Ordinal);Check(String.Join("|",x.ToArray())==String.Join("|",y.ToArray()),"archive exact DACL mismatch");}finally{LocalFree(sd);}}
    static IntPtr Open(string path,bool directory){IntPtr h=CreateFileW(path,directory?0x20080u:0x80020080u,directory?3u:1u,IntPtr.Zero,3,0x00200000|(directory?0x02000000u:0),IntPtr.Zero);Check(h!=Invalid&&h!=IntPtr.Zero,"archive object open failed");try{Identity(h,directory);Acl(h,directory?DirAcl:FileAcl);return h;}catch{CloseHandle(h);throw;}}
    static void CreateRoot(string path){IntPtr sd;uint size;Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(DirAcl,1,out sd,out size),"archive directory ACL unavailable");try{SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};Check(CreateDirectoryW(path,ref sa),"exclusive archive root creation failed");}finally{LocalFree(sd);}}
    internal sealed class Saved {public string Name,Id,Hash;}
    static byte[] Read(FileStream f){Check(f.Length>0&&f.Length<=16384,"archive file size invalid");byte[] b=new byte[(int)f.Length];int n=0;while(n<b.Length){int got=f.Read(b,n,b.Length-n);Check(got>0,"archive short read");n+=got;}Check(f.ReadByte()==-1,"archive file grew");return b;}
    static Saved Save(string root,string name,string text){Check(Regex.IsMatch(name,"\\A[a-z0-9.-]{1,48}\\z"),"invalid archive filename");byte[] b=Bytes(text,16384);IntPtr sd;uint size;Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(FileAcl,1,out sd,out size),"archive file ACL unavailable");try{SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};IntPtr h=CreateFileSecure(Path.Combine(root,name),0xc0020080,1,ref sa,1,0x80200000,IntPtr.Zero);Check(h!=Invalid&&h!=IntPtr.Zero,"exclusive archive file creation failed");using(FileStream f=new FileStream(new SafeFileHandle(h,true),FileAccess.ReadWrite)){Acl(h,FileAcl);string id=Identity(h,false);f.Write(b,0,b.Length);f.Flush(true);f.Position=0;Check(Hash(Read(f))==Hash(b),"archive readback mismatch");return new Saved{Name=name,Id=id,Hash=Hash(b)};}}finally{LocalFree(sd);}}
    static void VerifySaved(string root,Saved file){IntPtr h=Open(Path.Combine(root,file.Name),false);using(FileStream f=new FileStream(new SafeFileHandle(h,true),FileAccess.Read))Check(Identity(h,false)==file.Id&&Hash(Read(f))==file.Hash,"archive file changed");}
    static void ValidateControls(AiosGovernorServiceControl control,string run,string storeId,string broker,string client,string deniedSid,uint brokerPid,ulong brokerBirth,uint positivePid,ulong positiveBirth,uint deniedPid,ulong deniedBirth,string binaryHash,string before,string denied,string after,out Dictionary<string,string> contents,out Dictionary<string,string> hashes){
        Check(control!=null&&Run(run)&&Run(storeId)&&run!=storeId&&Regex.IsMatch(binaryHash??"","\\A[0-9a-f]{64}\\z")&&brokerPid>0&&positivePid>0&&deniedPid>0&&brokerPid!=positivePid&&brokerPid!=deniedPid&&positivePid!=deniedPid&&brokerBirth>0&&positiveBirth>0&&deniedBirth>0&&client!=deniedSid,"independent exchange pins required");
        control.VerifyArchiveInventory();contents=control.EvidenceContents();hashes=control.EvidenceHashes();Check(contents.Count==Required.Length&&hashes.Count==Required.Length,"incomplete or unexpected retained service evidence");foreach(string name in Required){string text,h;Check(contents.TryGetValue(name,out text)&&hashes.TryGetValue(name,out h)&&Hash(Bytes(text,4096))==h,"retained control hash mismatch");}
        Check(contents["positive-handoff.txt"]==run+" "+N(brokerPid)+" "+N(brokerBirth)+" "+broker+" "+client+" "+binaryHash+"\n","positive handoff mismatch");string pin=N(positivePid)+" "+N(positiveBirth)+"\n";Check(contents["pin-before.txt"]==pin&&contents["pin-after.txt"]==pin,"positive pin mismatch");
        FixtureNativeReceipts.Ready(contents["service-ready.json"],run,storeId,broker,brokerPid,brokerBirth);FixtureNativeReceipts.StoreReferences(contents["service-store.json"],run);FixtureNativeReceipts.Exchange(contents["service-before.json"],run,"before",client,positivePid,positiveBirth);FixtureNativeReceipts.Exchange(contents["service-after.json"],run,"after",client,positivePid,positiveBirth);FixtureNativeReceipts.ExchangesComplete(contents["service-exchanges-complete.json"],run);FixtureNativeReceipts.Cleanup(contents["service-cleanup.json"],run);FixtureNativeReceipts.Denied(denied,run,deniedSid,deniedPid,deniedBirth);Check(FixtureElevationBridge.ValidateReceiptPair(run,client,positivePid,positiveBirth,brokerPid,brokerBirth,before,after),"positive transcript pins mismatch");
    }
    static string Q(string value){
        Check(value!=null,"missing archive metadata");
        StringBuilder b=new StringBuilder("\"");
        foreach(char c in value){
            if(c=='"'||c=='\\')b.Append('\\').Append(c);
            else if(c<32||c>126)b.Append("\\u").Append(((int)c).ToString("x4",CultureInfo.InvariantCulture));
            else b.Append(c);
        }
        return b.Append('"').ToString();
    }
    internal static string StoreRecord(string run,WindowsServiceStoreObserver.Observation[] rows){
        Check(Run(run)&&rows!=null&&rows.Length==3,"missing native store observations");
        string[] kinds={"directory","sqlite","journal"};StringBuilder b=new StringBuilder("{\"run\":"+Q(run)+",\"observations\":[");
        for(int i=0;i<rows.Length;i++){
            WindowsServiceStoreObserver.Observation o=rows[i];
            Check(o!=null&&o.Kind==kinds[i]&&o.DirectObject&&o.FileIndex!=0&&o.CreationFileTime!=0,"invalid native observation");
            if(i>0)b.Append(',');
            b.Append("{\"kind\":"+Q(o.Kind)+",\"owner\":"+Q(o.Owner)+",\"dacl\":"+Q(o.Dacl)+",\"dos_path\":"+Q(o.DosPath)+",\"nt_path\":"+Q(o.NtPath)+",\"volume\":"+N(o.Volume)+",\"links\":"+N(o.Links)+",\"attributes\":"+N(o.Attributes)+",\"file_index\":"+N(o.FileIndex)+",\"size\":"+N(o.Size)+",\"creation_filetime\":"+N(o.CreationFileTime)+",\"direct_object\":true}");
        }
        return b.Append("]}\n").ToString();
    }
    internal static string LaunchRecord(string run,string storeId,string manifestHash,string fixtureHash,FixtureElevationBridge.Pin parent,FixtureElevationBridge.Pin controller){
        Check(Run(run)&&Run(storeId)&&run!=storeId&&Regex.IsMatch(manifestHash??"","\\A[0-9a-f]{64}\\z")&&Regex.IsMatch(fixtureHash??"","\\A[0-9a-f]{64}\\z")&&parent!=null&&controller!=null&&!parent.Elevated&&controller.Elevated&&parent.Pid!=controller.Pid&&parent.Sid==controller.Sid&&parent.Image==controller.Image&&parent.Sha256==controller.Sha256&&controller.Sha256!=fixtureHash,"independent launch pins required");
        string manifest="AIOS_GOVERNOR_DISPOSABLE_SERVICE_V1\nrun "+run+"\nstore "+storeId+"\ncontroller_sha256 "+controller.Sha256+"\nfixture_sha256 "+fixtureHash+"\n";
        Check(Hash(Bytes(manifest,512))==manifestHash,"approved manifest digest mismatch");
        return "{\"schema\":1,\"run\":"+Q(run)+",\"store_id\":"+Q(storeId)+",\"approved_manifest_sha256\":"+Q(manifestHash)+",\"controller_sha256\":"+Q(controller.Sha256)+",\"fixture_sha256\":"+Q(fixtureHash)+",\"parent_pid\":"+N(parent.Pid)+",\"parent_birth\":"+N(parent.Birth)+",\"controller_pid\":"+N(controller.Pid)+",\"controller_birth\":"+N(controller.Birth)+",\"sid\":"+Q(parent.Sid)+",\"controller_image\":"+Q(controller.Image)+",\"authorizes_dispatch\":false}\n";
    }
    // A final seal is written only after observed cleanup and healthy watchdog exit.
    // The seal binds the exact initial archive and measured counters; it is not admission.
    internal static string FinalRecord(string run,string manifestHash,string accountManifestHash,ServiceFixtureWatchdog.Report r){
        Check(Run(run)&&Regex.IsMatch(manifestHash??"","\\A[0-9a-f]{64}\\z")&&Regex.IsMatch(accountManifestHash??"","\\A[0-9a-f]{64}\\z")&&r!=null&&r.ObservationOK&&r.WatchdogExited&&r.Samples>0&&r.Failure==null&&r.LastSampleAgeMs>=0&&r.LastSampleAgeMs<5000&&r.ElapsedMs>=0&&r.ElapsedMs<240000&&ServiceHostGuard.FitsSetupCeilings(r.SampledPeakRamMiB,r.MinimumAvailableMiB,r.MinimumCommitMiB,r.SampledPeakVramMiB),"incomplete final observations");
        return "{\"schema\":1,\"run\":"+Q(run)+",\"archive_manifest_sha256\":"+Q(manifestHash)+",\"account_manifest_sha256\":"+Q(accountManifestHash)+",\"fixture_verified\":true,\"cleanup_verified\":true,\"watchdog_exited\":true,\"samples\":"+N((ulong)r.Samples)+",\"sampled_peak_ram_mib\":"+N(r.SampledPeakRamMiB)+",\"sampled_peak_vram_mib\":"+N(r.SampledPeakVramMiB)+",\"minimum_available_mib\":"+N(r.MinimumAvailableMiB)+",\"minimum_commit_mib\":"+N(r.MinimumCommitMiB)+",\"elapsed_ms\":"+N((ulong)r.ElapsedMs)+",\"last_sample_age_ms\":"+N((ulong)r.LastSampleAgeMs)+",\"decision\":\"HOLD\",\"authorizes_dispatch\":false,\"inventory_verified\":false,\"model_invoked\":false}\n";
    }
    internal sealed class VerifiedArchive {
        readonly string run,root,id,deniedSid;readonly List<Saved> saved;readonly uint controllerPid,deniedPid;readonly ulong controllerBirth,deniedBirth;
        internal string PathName {get{return root;}}
        internal VerifiedArchive(string run,string root,string id,List<Saved> saved,string deniedSid,uint controllerPid,ulong controllerBirth,uint deniedPid,ulong deniedBirth){this.run=run;this.root=root;this.id=id;this.saved=saved;this.deniedSid=deniedSid;this.controllerPid=controllerPid;this.controllerBirth=controllerBirth;this.deniedPid=deniedPid;this.deniedBirth=deniedBirth;}
        internal void Seal(ServiceFixtureWatchdog.Report resources,RecoveryRootDraft.VerifiedAccountArchive account){
            Check(account!=null,"account archive missing");account.VerifyFor(run,deniedSid,controllerPid,controllerBirth,deniedPid,deniedBirth);RequireAbsence(run,true);IntPtr h=Open(root,true);
            try{
                Check(Identity(h,true)==id&&Directory.GetFileSystemEntries(root).Length==saved.Count,"archive changed before seal");
                foreach(Saved file in saved)VerifySaved(root,file);
                Saved final=Save(root,"fixture-final.json",FinalRecord(run,saved[saved.Count-1].Hash,account.ManifestHash,resources));
                VerifySaved(root,final);foreach(Saved file in saved)VerifySaved(root,file);
                Check(Identity(h,true)==id&&Directory.GetFileSystemEntries(root).Length==saved.Count+1,"sealed archive changed");
                Acl(h,DirAcl);RequireAbsence(run,true);account.VerifyFor(run,deniedSid,controllerPid,controllerBirth,deniedPid,deniedBirth);
            }finally{CloseHandle(h);}
        }
    }
    // Caller must still independently establish retained service/child process
    // exits and native store ACL observations. This method checks exact records
    // and independently observes absence before any source evidence deletion.
    public static VerifiedArchive ArchiveCompleteAndRemove(AiosGovernorServiceControl control,string run,string storeId,string broker,string client,string deniedSid,uint brokerPid,ulong brokerBirth,uint positivePid,ulong positiveBirth,uint deniedPid,ulong deniedBirth,string binaryHash,string before,string denied,string after,WindowsServiceStoreObserver.Observation[] store,string manifestHash,FixtureElevationBridge.Pin parent,FixtureElevationBridge.Pin controller){
        Check(Environment.GetEnvironmentVariable("AIOS_GOVERNOR_ACCOUNT_FIXTURE")==run,"explicit fixture run required");using(WindowsIdentity id=WindowsIdentity.GetCurrent())Check(new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator),"reviewed elevated controller required");Dictionary<string,string> contents,hashes;ValidateControls(control,run,storeId,broker,client,deniedSid,brokerPid,brokerBirth,positivePid,positiveBirth,deniedPid,deniedBirth,binaryHash,before,denied,after,out contents,out hashes);RequireAbsence(run);
        string root=Path.Combine(CommonRoot(),"AIOSGovernorServiceEvidence-"+run);CreateRoot(root);IntPtr h=Open(root,true);try{string directoryId=Identity(h,true);List<Saved> saved=new List<Saved>();foreach(string name in Required)saved.Add(Save(root,name,contents[name]));saved.Add(Save(root,"positive-before.json",before));saved.Add(Save(root,"negative-denied.json",denied));saved.Add(Save(root,"positive-after.json",after));saved.Add(Save(root,"native-store.json",StoreRecord(run,store)));saved.Add(Save(root,"launch-provenance.json",LaunchRecord(run,storeId,manifestHash,binaryHash,parent,controller)));StringBuilder manifest=new StringBuilder("{\"schema\":1,\"run\":\""+run+"\",\"store_id\":\""+storeId+"\",\"archive_identity\":\""+directoryId+"\",\"binary_sha256\":\""+binaryHash+"\",\"service_absent\":true,\"pipe_absent\":true,\"protected_absent\":true,\"files\":[");bool first=true;foreach(Saved file in saved){if(!first)manifest.Append(',');first=false;manifest.Append("{\"name\":\""+file.Name+"\",\"id\":\""+file.Id+"\",\"sha256\":\""+file.Hash+"\"}");}manifest.Append("],\"decision\":\"HOLD\",\"authorizes_dispatch\":false}\n");saved.Add(Save(root,"archive-manifest.json",manifest.ToString()));foreach(Saved file in saved)VerifySaved(root,file);Check(Identity(h,true)==directoryId&&Directory.GetFileSystemEntries(root).Length==saved.Count,"archive root/file set changed");Acl(h,DirAcl);
            Dictionary<string,string> again,againHashes;ValidateControls(control,run,storeId,broker,client,deniedSid,brokerPid,brokerBirth,positivePid,positiveBirth,deniedPid,deniedBirth,binaryHash,before,denied,after,out again,out againHashes);foreach(string name in Required)Check(again[name]==contents[name]&&againHashes[name]==hashes[name],"retained source evidence changed");RequireAbsence(run);control.RemoveArchivedEvidence(hashes);return new VerifiedArchive(run,root,directoryId,saved,deniedSid,controller.Pid,controller.Birth,deniedPid,deniedBirth);
        }finally{CloseHandle(h);}
    }
}
