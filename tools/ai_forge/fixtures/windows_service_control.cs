// Source-only helper for one explicitly approved disposable Windows service
// fixture. No entrypoint, process control, service management, network or
// authorization decisions. Caller independently validates evidence and owns cleanup.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Threading;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32.SafeHandles;

public sealed class AiosGovernorServiceControl : IDisposable {
    const string Prefix="AIOSGovernorFixture-";
    const uint ReadControl=0x20000, ReadAttributes=0x80;
    const uint Read=0x80000000, Write=0x40000000;
    const uint OpenExisting=3, CreateNew=1, Direct=0x00200000, DirectoryFlag=0x02000000;
    const string Admin="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
    static readonly string[] Order={"before","denied","after","ack"};
    readonly string run, broker, client, denied, control, observation;
    readonly Dictionary<string,SafeWaitHandle> events=new Dictionary<string,SafeWaitHandle>(StringComparer.Ordinal);
    readonly List<SafeFileHandle> directories=new List<SafeFileHandle>();
    readonly HashSet<string> receipts=new HashSet<string>(StringComparer.Ordinal);
    readonly Dictionary<string,Evidence> evidence=new Dictionary<string,Evidence>(StringComparer.Ordinal);
    uint positivePid; ulong positiveBirth; bool beforePin, afterPin, handoff, disposed, cleanupBegun;
    int next;

    [StructLayout(LayoutKind.Sequential)] struct SA { public int length; public IntPtr descriptor; public int inherit; }
    [StructLayout(LayoutKind.Sequential)] struct FI {
        public uint attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME created, accessed, written;
        public uint volume, sizeHigh, sizeLow, links, indexHigh, indexLow;
    }
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text,uint rev,out IntPtr desc,out uint size);
    [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,uint kind,uint info,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr sd);
    [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr sd);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeWaitHandle CreateEventW(ref SA attrs,bool manual,bool initial,string name);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetEvent(SafeWaitHandle h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(SafeWaitHandle h,uint ms);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,ref SA attrs,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,EntryPoint="CreateFileW")]
    static extern SafeFileHandle OpenFile(string path,uint access,uint share,IntPtr attrs,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h,out FI info);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool ReadFile(SafeFileHandle h,byte[] buffer,uint count,out uint read,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetFilePointerEx(SafeFileHandle h,long distance,out long position,uint method);
    [StructLayout(LayoutKind.Sequential)] struct Disposition { [MarshalAs(UnmanagedType.U1)] public bool delete; }
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h,int cls,ref Disposition info,uint length);
    sealed class Evidence {
        public string path,sddl,text,hash;
        public FI identity;
        public SafeFileHandle handle;
    }

    static void Check(bool good) { if(!good) throw new InvalidOperationException("fixture control evidence unavailable"); }
    static bool Sid(string s,bool service) {
        return s!=null && s.Length<=80 && Regex.IsMatch(s,service?
            @"\AS-1-5-80-(?:[0-9]+-){4}[0-9]+\z":@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z") &&
            s!="S-1-5-80-0-0-0-0-0" && new SecurityIdentifier(s).Value==s;
    }
    static void RequireAdmin() {
        // Refuse to act under a thread impersonation token.
        using(WindowsIdentity thread=WindowsIdentity.GetCurrent(true)) Check(thread==null);
        using(WindowsIdentity id=WindowsIdentity.GetCurrent())
            Check(new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator));
    }
    static SA Security(string sddl) {
        IntPtr d;uint length;
        Check(ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl,1,out d,out length));
        return new SA {length=Marshal.SizeOf(typeof(SA)),descriptor=d,inherit=0};
    }
    static string[] AceSet(RawAcl acl) {
        Check(acl!=null&&acl.Count<=12);
        string[] values=new string[acl.Count];
        for(int i=0;i<acl.Count;i++) {
            byte[] bytes=new byte[acl[i].BinaryLength];acl[i].GetBinaryForm(bytes,0);
            values[i]=Convert.ToBase64String(bytes);
        }
        Array.Sort(values,StringComparer.Ordinal);return values;
    }
    static void ExactSecurity(IntPtr handle,uint kind,string sddl) {
        IntPtr owner,g,d,s,descriptor;
        Check(GetSecurityInfo(handle,kind,5,out owner,out g,out d,out s,out descriptor)==0 && descriptor!=IntPtr.Zero);
        try {
            uint length=GetSecurityDescriptorLength(descriptor);Check(length>0&&length<=8192);
            byte[] bytes=new byte[(int)length];Marshal.Copy(descriptor,bytes,0,bytes.Length);
            RawSecurityDescriptor actual=new RawSecurityDescriptor(bytes,0), expected=new RawSecurityDescriptor(sddl);
            Check(actual.Owner!=null&&actual.Owner.Equals(expected.Owner));
            Check((actual.ControlFlags&ControlFlags.DiscretionaryAclProtected)==(expected.ControlFlags&ControlFlags.DiscretionaryAclProtected));
            string[] a=AceSet(actual.DiscretionaryAcl),e=AceSet(expected.DiscretionaryAcl);
            Check(a.Length==e.Length);
            for(int i=0;i<a.Length;i++) Check(a[i]==e[i]);
        } finally { LocalFree(descriptor); }
    }
    static FI Inspect(SafeFileHandle h,bool directory) {
        FI i=new FI();Check(!h.IsInvalid&&GetFileInformationByHandle(h,out i));
        Check((i.attributes&0x400)==0 && ((i.attributes&0x10)!=0)==directory);
        if(!directory) Check(i.links==1);
        return i;
    }
    static void Ancestors(string path) {
        for(DirectoryInfo d=new DirectoryInfo(path);d!=null;d=d.Parent)
            using(SafeFileHandle h=OpenFile(d.FullName,ReadAttributes,7,IntPtr.Zero,OpenExisting,Direct|DirectoryFlag,IntPtr.Zero))
                Inspect(h,true);
    }
    void RetainDirectory(string path,string sddl) {
        SafeFileHandle h=OpenFile(path,ReadAttributes|ReadControl,3,IntPtr.Zero,OpenExisting,Direct|DirectoryFlag,IntPtr.Zero);
        try { Inspect(h,true);ExactSecurity(h.DangerousGetHandle(),1,sddl);directories.Add(h); }
        catch { h.Dispose();throw; }
    }
    void NewEvent(string phase,string sid) {
        // Native API returns ERROR_ALREADY_EXISTS even if caller obtains a
        // handle. Never reset/signal a pre-existing object.
        string sddl="O:BAD:P(A;;0x001f0003;;;SY)(A;;0x001f0003;;;BA)(A;;0x00100000;;;"+sid+")";
        SA sa=Security(sddl);
        try {
            SafeWaitHandle h=CreateEventW(ref sa,true,false,@"Global\"+Prefix+run+"-"+phase+"-go");
            int error=Marshal.GetLastWin32Error();
            try {
                Check(!h.IsInvalid&&error!=183);
                ExactSecurity(h.DangerousGetHandle(),6,sddl);
                Check(WaitForSingleObject(h,0)==258);
                events.Add(phase,h);
            } catch {h.Dispose();throw;}
        } finally {LocalFree(sa.descriptor);}
    }
    public AiosGovernorServiceControl(string runId,string brokerSid,string clientSid,string deniedSid) {
        Check(runId!=null&&Regex.IsMatch(runId,@"\A[0-9a-f]{32}\z")&&Sid(brokerSid,true)&&Sid(clientSid,false)&&Sid(deniedSid,false)&&clientSid!=deniedSid);
        RequireAdmin();
        run=runId;broker=brokerSid;client=clientSid;denied=deniedSid;
        string basePath=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check(Regex.IsMatch(basePath,@"\A[A-Za-z]:\\")&&basePath==Path.GetFullPath(basePath)&&new DriveInfo(Path.GetPathRoot(basePath)).DriveType==DriveType.Fixed);
        string root=Path.Combine(basePath,Prefix+run);control=Path.Combine(root,"control");observation=Path.Combine(root,"observation");
        try {
            Ancestors(basePath);
            RetainDirectory(root,Admin+"(A;;0x001200ad;;;"+broker+")(A;;0x001000a0;;;"+client+")(A;;0x001000a0;;;"+denied+")");
            RetainDirectory(control,"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;"+broker+")(A;;0x001000a0;;;"+client+")");
            RetainDirectory(observation,"O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x001200ab;;;"+broker+")(A;OIIO;0x001301bf;;;"+broker+")");
            Check(Directory.GetFileSystemEntries(control).Length==0&&Directory.GetFileSystemEntries(observation).Length==0);
            foreach(string phase in Order) NewEvent(phase,phase=="denied"?denied:client);
        } catch {Dispose();throw;}
    }
    void Active() {Check(!disposed&&!cleanupBegun);RequireAdmin();}
    static bool SameFile(FI a,FI b) {
        return a.volume==b.volume&&a.indexHigh==b.indexHigh&&a.indexLow==b.indexLow&&
            a.sizeHigh==b.sizeHigh&&a.sizeLow==b.sizeLow&&
            a.created.dwHighDateTime==b.created.dwHighDateTime&&a.created.dwLowDateTime==b.created.dwLowDateTime&&
            a.written.dwHighDateTime==b.written.dwHighDateTime&&a.written.dwLowDateTime==b.written.dwLowDateTime;
    }
    static string Hash(byte[] bytes) {
        using(SHA256 sha=SHA256.Create()) return BitConverter.ToString(sha.ComputeHash(bytes)).Replace("-","").ToLowerInvariant();
    }
    static byte[] ReadBytes(SafeFileHandle h,FI i) {
        Check(i.sizeHigh==0&&i.sizeLow>=3&&i.sizeLow<=4097);
        long pos;Check(SetFilePointerEx(h,0,out pos,0)&&pos==0);
        byte[] result=new byte[(int)i.sizeLow];int offset=0;
        while(offset<result.Length) {
            byte[] chunk=new byte[result.Length-offset];uint got;
            Check(ReadFile(h,chunk,(uint)chunk.Length,out got,IntPtr.Zero)&&got>0&&got<=chunk.Length);
            Buffer.BlockCopy(chunk,0,result,offset,(int)got);offset+=(int)got;
        }
        byte[] extra=new byte[1];uint end;
        Check(ReadFile(h,extra,1,out end,IntPtr.Zero)&&end==0&&SameFile(i,Inspect(h,false)));
        return result;
    }
    Evidence RetainEvidence(string name,string path,string sddl,byte[] expected,FI? created) {
        Check(!evidence.ContainsKey(name));
        // Prevent subsequent writes/deletes until independent cleanup. A
        // service writer still holding the file causes this open to fail.
        SafeFileHandle h=OpenFile(path,Read|ReadControl,1,IntPtr.Zero,OpenExisting,Direct,IntPtr.Zero);
        if(h.IsInvalid){int error=Marshal.GetLastWin32Error();h.Dispose();throw new Win32Exception(error);}
        try {
            FI i=Inspect(h,false);ExactSecurity(h.DangerousGetHandle(),1,sddl);
            if(created.HasValue) {
                FI c=created.Value;
                Check(c.volume==i.volume&&c.indexHigh==i.indexHigh&&c.indexLow==i.indexLow&&
                    c.created.dwHighDateTime==i.created.dwHighDateTime&&c.created.dwLowDateTime==i.created.dwLowDateTime);
            }
            byte[] b=ReadBytes(h,i);
            if(expected!=null)Check(Hash(expected)==Hash(b));
            Check(b[b.Length-1]==10);
            for(int n=0;n<b.Length-1;n++)Check(b[n]>=32&&b[n]<=126);
            if(name.StartsWith("service-",StringComparison.Ordinal))Check(b[0]==123&&b[b.Length-2]==125);
            Evidence item=new Evidence {path=path,sddl=sddl,text=Encoding.ASCII.GetString(b),hash=Hash(b),identity=i,handle=h};
            evidence.Add(name,item);return item;
        } catch {h.Dispose();throw;}
    }
    string WriteEvidence(string name,string sddl,string content) {
        string path=Path.Combine(control,name);
        byte[] bytes=Encoding.ASCII.GetBytes(content);
        Check(bytes.Length>0&&bytes.Length<=512&&!evidence.ContainsKey(name));
        SA sa=Security(sddl);
        // Flush and close before re-opening in read-only/no-delete mode
        // compatible with the fixture clients' read handles.
        try {
            FI created;
            using(SafeFileHandle h=CreateFileW(path,Write|ReadControl|ReadAttributes,0,ref sa,CreateNew,Direct|0x80,IntPtr.Zero)) {
                Inspect(h,false);ExactSecurity(h.DangerousGetHandle(),1,sddl);
                // FileStream owns h. Inspect before stream disposal; close
                // updates the timestamp on some file systems, so match the
                // stable creation identity separately during the readback.
                using(FileStream f=new FileStream(h,FileAccess.Write)){
                    f.Write(bytes,0,bytes.Length);f.Flush(true);created=Inspect(h,false);
                }
            }
            // Exact content + same creation/volume/index on the newly opened
            // handle, then retain the final post-close timestamps for cleanup.
            Evidence item=RetainEvidence(name,path,sddl,bytes,created);
            return item.text;
        } finally {LocalFree(sa.descriptor);}
    }
    public string WritePositiveHandoff(uint brokerPid,ulong brokerBirth,string binarySha256) {
        Active();Check(!handoff&&next==0&&!beforePin&&receipts.Contains("service-ready.json")&&brokerPid>0&&brokerBirth>0&&
            binarySha256!=null&&Regex.IsMatch(binarySha256,@"\A[0-9a-f]{64}\z"));
        string content=run+" "+brokerPid.ToString(CultureInfo.InvariantCulture)+" "+brokerBirth.ToString(CultureInfo.InvariantCulture)+
            " "+broker+" "+client+" "+binarySha256+"\n";
        string text=WriteEvidence("positive-handoff.txt",Admin+"(A;;FR;;;"+client+")",content);
        handoff=true;return text;
    }
    public void WritePin(string phase,uint pid,ulong birth) {
        Active();Check(pid>0&&birth>0&&handoff&&receipts.Contains("service-ready.json"));
        Check((phase=="before"&&next==0&&!beforePin)||(phase=="after"&&next==2&&beforePin&&!afterPin&&pid==positivePid&&birth==positiveBirth));
        WriteEvidence("pin-"+phase+".txt",Admin+"(A;;FRFX;;;"+broker+")",
            pid.ToString(CultureInfo.InvariantCulture)+" "+birth.ToString(CultureInfo.InvariantCulture)+"\n");
        if(phase=="before"){positivePid=pid;positiveBirth=birth;beforePin=true;}else afterPin=true;
    }
    public void Signal(string phase) {
        Active();Check(next<Order.Length&&Order[next]==phase);
        // Mere receipt presence is not approval; caller independently checks
        // provenance, contents, SCM and retained client/negative child handles.
        Check((phase=="before"&&beforePin&&receipts.Contains("service-ready.json")&&receipts.Contains("service-store.json"))||
              (phase=="denied"&&receipts.Contains("service-before.json"))||
              (phase=="after"&&afterPin)||(phase=="ack"&&receipts.Contains("service-after.json")&&receipts.Contains("service-exchanges-complete.json")));
        SafeWaitHandle h=events[phase];
        Check(WaitForSingleObject(h,0)==258&&SetEvent(h));next++;
    }
    public string ReadReceipt(string name) {
        Active();Check(name=="service-ready.json"||name=="service-store.json"||name=="service-before.json"||name=="service-after.json"||name=="service-exchanges-complete.json"||name=="service-cleanup.json"||name=="service-error.json");
        Evidence item;
        if(!evidence.TryGetValue(name,out item))item=RetainEvidence(name,Path.Combine(observation,name),
            "O:"+broker+"D:(A;ID;FA;;;SY)(A;ID;FA;;;BA)(A;ID;0x001301bf;;;"+broker+")",null,null);
        receipts.Add(name);
        return item.text;
    }
    // Only absence or a writer's sharing/lock violation is transient. Do not
    // retry identity, ACL, content or other access failures.
    public string ReadReceiptWhenReady(string name,int milliseconds) {
        Check(milliseconds>0&&milliseconds<=15000);
        Stopwatch clock=Stopwatch.StartNew();
        while(true){
            try{return ReadReceipt(name);}
            catch(Win32Exception e){if(e.NativeErrorCode!=2&&e.NativeErrorCode!=32&&e.NativeErrorCode!=33)throw;}
            if(clock.ElapsedMilliseconds>=milliseconds)throw new TimeoutException("receipt writer did not finish");
            Thread.Sleep(20);
        }
    }
    public Dictionary<string,string> EvidenceHashes() {
        Active();Dictionary<string,string> hashes=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach(KeyValuePair<string,Evidence> pair in evidence)hashes.Add(pair.Key,pair.Value.hash);
        return hashes;
    }
    public Dictionary<string,string> EvidenceContents() {
        Active();Dictionary<string,string> contents=new Dictionary<string,string>(StringComparer.Ordinal);
        foreach(KeyValuePair<string,Evidence> pair in evidence)contents.Add(pair.Key,pair.Value.text);
        return contents;
    }
    void Inventory(string dir) {
        string[] paths=Directory.GetFileSystemEntries(dir);
        int expected=0;
        foreach(Evidence item in evidence.Values)if(Path.GetDirectoryName(item.path)==dir)expected++;
        Check(paths.Length==expected);
        foreach(string path in paths) {
            Evidence item;
            Check(evidence.TryGetValue(Path.GetFileName(path),out item)&&item.path==path);
        }
    }
    // Before archiving, re-open the exact three fixed directories and verify
    // retained identities and ACLs. Unknown receipts or missing parent => HOLD.
    public void VerifyArchiveInventory() {
        Active();Check(directories.Count==3);
        string root=Path.GetDirectoryName(control);
        string[] paths={root,control,observation};
        string[] acl={Admin+"(A;;0x001200ad;;;"+broker+")(A;;0x001000a0;;;"+client+")(A;;0x001000a0;;;"+denied+")",
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;"+broker+")(A;;0x001000a0;;;"+client+")",
            "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x001200ab;;;"+broker+")(A;OIIO;0x001301bf;;;"+broker+")"};
        for(int n=0;n<paths.Length;n++) {
            FI retained=Inspect(directories[n],true);
            ExactSecurity(directories[n].DangerousGetHandle(),1,acl[n]);
            using(SafeFileHandle h=OpenFile(paths[n],ReadAttributes|ReadControl,3,IntPtr.Zero,OpenExisting,Direct|DirectoryFlag,IntPtr.Zero)) {
                FI named=Inspect(h,true);ExactSecurity(h.DangerousGetHandle(),1,acl[n]);
                Check(retained.volume==named.volume&&retained.indexHigh==named.indexHigh&&retained.indexLow==named.indexLow&&
                    retained.created.dwHighDateTime==named.created.dwHighDateTime&&retained.created.dwLowDateTime==named.created.dwLowDateTime);
            }
        }
        Inventory(control);Inventory(observation);
        foreach(Evidence item in evidence.Values) {
            FI actual=Inspect(item.handle,false);Check(SameFile(item.identity,actual));
            ExactSecurity(item.handle.DangerousGetHandle(),1,item.sddl);Check(Hash(ReadBytes(item.handle,actual))==item.hash);
        }
    }
    // Caller has independently verified service/children exited and retained
    // exact archived receipt/pin/handoff content and hashes outside the fixture.
    // Hash equality alone does not prove that independent verification happened.
    public void RemoveArchivedEvidence(IDictionary<string,string> archivedHashes) {
        Active();Check(archivedHashes!=null&&archivedHashes.Count==evidence.Count);
        foreach(KeyValuePair<string,Evidence> pair in evidence) {
            string hash;Check(archivedHashes.TryGetValue(pair.Key,out hash)&&hash==pair.Value.hash);
            Check(SameFile(pair.Value.identity,Inspect(pair.Value.handle,false)));
        }
        Inventory(control);Inventory(observation);
        cleanupBegun=true;
        List<SafeFileHandle> deletion=new List<SafeFileHandle>();
        try {
            // Release each read-only retention handle only when prepared to
            // replace it with an exclusive delete-capable same-object handle.
            // Revalidate everything before deleting any file. No path deletion.
            foreach(Evidence item in evidence.Values) {
                item.handle.Dispose();
                SafeFileHandle h=OpenFile(item.path,Read|ReadControl|0x10000,0,IntPtr.Zero,OpenExisting,Direct,IntPtr.Zero);
                deletion.Add(h);
                FI identity=Inspect(h,false);
                Check(SameFile(item.identity,identity));
                ExactSecurity(h.DangerousGetHandle(),1,item.sddl);
                Check(Hash(ReadBytes(h,identity))==item.hash);
            }
            Inventory(control);Inventory(observation);
            foreach(SafeFileHandle h in deletion) {
                Disposition info=new Disposition {delete=true};
                Check(SetFileInformationByHandle(h,4,ref info,(uint)Marshal.SizeOf(typeof(Disposition))));
            }
        } finally {foreach(SafeFileHandle h in deletion)h.Dispose();}
        Check(Directory.GetFileSystemEntries(control).Length==0&&Directory.GetFileSystemEntries(observation).Length==0);
    }
    public void Dispose() {
        if(disposed)return;disposed=true;
        foreach(SafeWaitHandle h in events.Values)h.Dispose();
        events.Clear();
        foreach(Evidence item in evidence.Values)item.handle.Dispose();
        evidence.Clear();
        for(int i=directories.Count-1;i>=0;i--)directories[i].Dispose();
        directories.Clear();
    }
}
