// SOURCE-ONLY, ignored draft. W3-C protected journal storage reuses exact
// W3-B protected ancestor/ACL/direct handle helpers in the same partial type.
// No P/Invoke declarations, launch/SCM calls, account actions or live factory.
// Native W3-B approval/result must exist before a separately reviewed W3-C
// controller may expose a construction route. Do NOT wire to a launcher now.
using System;
using System.Collections.Generic;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using J=W3CNeverStartedJournalDraft;
using E=FixtureW3BStageEvidence;

internal sealed partial class W3BProtectedBoundaryDraft {
    // All operations use fixed run namespace and seven fixed filenames.
    // No arbitrary paths, general-purpose write helper, remove or retry.
    sealed class W3CJournalBoundary : J.Boundary, IDisposable {
        static readonly string[] Order={"create-intent.txt","created-handle.txt","registered.txt","delete-intent.txt",
            "delete-returned.txt","closed-absent.txt","final.txt"};
        readonly J.Binding expected;
        // Future authenticated controller verifies independent W3-B result,
        // exact W3-C manifest/hash, launch image/peer/kernel pins, watchdog and
        // stage/account journal evidence. A caller claim or boolean is NOT proof.
        readonly Action<J.Binding,bool> reverifyApprovedController;
        readonly List<AncestorPin> parents=new List<AncestorPin>();
        readonly Dictionary<string,FileStream> leases=new Dictionary<string,FileStream>(StringComparer.Ordinal);
        readonly Dictionary<string,string> ids=new Dictionary<string,string>(StringComparer.Ordinal);
        readonly Dictionary<string,byte[]> saved=new Dictionary<string,byte[]>(StringComparer.Ordinal);
        readonly HashSet<string> observedIds=new HashSet<string>(StringComparer.Ordinal);
        SafeFileHandle retainedRoot;
        string rootId;
        int next;
        bool rootAttempted,failed,disposed;
        // Deliberately private and no factory. No approved W3-C launcher exists.
        private W3CJournalBoundary(J.Binding binding,Action<J.Binding,bool> verify){
            Check(binding!=null&&verify!=null&&J.DirAcl==E.RootAcl&&J.FileAcl==E.FileAcl,"exact protected storage binding required");
            expected=binding;reverifyApprovedController=verify;
            observedIds.Add(binding.RootIdentity.Substring(0,25));observedIds.Add(binding.ImageIdentity.Substring(0,25));
            observedIds.Add(binding.AccountJournalIdentity);observedIds.Add(binding.StageJournalIdentity);
            Check(observedIds.Count==4,"source ownership collision");
        }
        void Same(J.Binding binding){
            Check(W3CStoppedServiceDraft.NativeActivationEnabled,"W3-C native journal activation unavailable");
            Check(!disposed&&!failed&&Object.ReferenceEquals(expected,binding)&&
                CommonRoot()==expected.Common&&binding.JournalPath==Path.Combine(CommonRoot(),"AIOSGovernorSCMJournal-"+binding.Run)&&
                Environment.GetEnvironmentVariable("AIOS_GOVERNOR_W3C_SERVICE_FIXTURE")==binding.Run,
                "exact W3-C run binding unavailable");
        }
        void RequireSelf(J.Binding binding){
            Same(binding);
            // Query-only current process high split token + same user, no
            // thread impersonation, then real current PID/FILETIME birth.
            FixtureElevatedTelemetry.RequireCurrentHigh(binding.Client);
            FT c=new FT(),e=new FT(),k=new FT(),u=new FT();IntPtr self=GetCurrentProcess();
            Check(GetProcessId(self)==binding.ControllerPid&&GetProcessTimes(self,out c,out e,out k,out u)&&
                c.Value==binding.ControllerBirth,"authenticated W3-C controller identity changed");
        }
        public void RequireAuthenticatedController(J.Binding binding,bool beforeCreate){
            RequireSelf(binding);
            // beforeCreate means BEFORE SCM CreateService, not that the
            // journal root must remain absent. The journal exists on repeated
            // pre-create checks after its exclusive creation.
            // This callback MUST re-open exact independently approved manifest
            // and retained image/peer handles and compare expected hashes/pins;
            // it is the future native launch boundary, not implemented here.
            reverifyApprovedController(binding,beforeCreate);
            RequireSelf(binding);
        }
        void VerifyRoot(){
            RecheckAncestors(parents);
            Check(retainedRoot!=null&&!retainedRoot.IsClosed&&Id(Inspect(retainedRoot,true))==rootId,"retained SCM journal root changed");
            Acl(retainedRoot,J.DirAcl);
            using(SafeFileHandle h=Open(expected.JournalPath,true))
                Check(Id(Inspect(h,true))==rootId,"named SCM journal root changed");
            RecheckAncestors(parents);
        }
        public string CreateNewRoot(J.Binding binding){
            try{
                Check(!rootAttempted&&!failed,"SCM journal root already attempted");rootAttempted=true;
                RequireAuthenticatedController(binding,true);
                RetainAncestors(binding.Common,parents);
                RequireAuthenticatedController(binding,true);RecheckAncestors(parents);
                IntPtr sd;uint n;Native(ConvertStringSecurityDescriptorToSecurityDescriptorW(J.DirAcl,1,out sd,out n));
                try{
                    SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};
                    RecheckAncestors(parents);
                    Native(CreateDirectoryW(binding.JournalPath,ref sa));
                }finally{LocalFree(sd);}
                retainedRoot=Open(binding.JournalPath,true);
                rootId=Id(Inspect(retainedRoot,true));Check(observedIds.Add(rootId),"SCM journal identity collision");
                VerifyRoot();Check(BoundedEntries(binding.JournalPath,Order.Length).Count==0,"new SCM journal not empty");
                VerifyRoot();return rootId;
            }catch{failed=true;throw;}
        }
        public J.RootObservation ReadProtected(J.Binding binding){
            Same(binding);
            try{
                VerifyRoot();var inventory=new List<J.FileObservation>();var seen=new HashSet<string>(StringComparer.Ordinal);
                foreach(string path in BoundedEntries(binding.JournalPath,Order.Length)){
                    string name=Path.GetFileName(path);FileStream lease=null;string pin=null;byte[] content=null;
                    Check(seen.Add(name)&&leases.TryGetValue(name,out lease)&&ids.TryGetValue(name,out pin)&&saved.TryGetValue(name,out content),"unowned SCM journal entry");
                    FI info=Inspect(lease.SafeFileHandle,false);Acl(lease.SafeFileHandle,J.FileAcl);
                    Check(Id(info)==pin&&Equal(Read(lease),content),"retained SCM journal file changed");
                    using(SafeFileHandle h=Open(path,false))using(FileStream fresh=new FileStream(h,FileAccess.Read)){
                        FI observed=Inspect(h,false);byte[] bytes=Read(fresh);
                        Check(Id(observed)==pin&&Equal(bytes,content),"named SCM journal file changed");
                        inventory.Add(new J.FileObservation(name,pin,J.FileAcl,true,observed.links,bytes));
                    }
                }
                Check(seen.Count==saved.Count&&seen.Count==ids.Count&&seen.Count==leases.Count&&
                    BoundedEntries(binding.JournalPath,Order.Length).Count==seen.Count,"SCM journal inventory changed");
                VerifyRoot();return new J.RootObservation(binding.JournalPath,rootId,J.DirAcl,true,inventory.ToArray());
            }catch{failed=true;throw;}
        }
        public string WriteNewAndFlush(J.Binding binding,string name,byte[] exactBytes){
            // During post-create/delete records the controller may be unable
            // to continue. Failure is HOLD: never synthesize or retry.
            try{
                RequireAuthenticatedController(binding,next==0);
                Check(next<Order.Length&&name==Order[next]&&exactBytes!=null&&exactBytes.Length>0&&exactBytes.Length<=Cap,"invalid SCM journal sequence/bytes");
                ReadProtected(binding);
                string path=Path.Combine(binding.JournalPath,name),id=null;
                IntPtr sd;uint n;Native(ConvertStringSecurityDescriptorToSecurityDescriptorW(J.FileAcl,1,out sd,out n));
                try{
                    SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};
                    VerifyRoot();
                    using(SafeFileHandle h=CreateFileSecure(path,0xc0020080,0,ref sa,1,0x80200000,IntPtr.Zero)){
                        FI info=Inspect(h,false);Acl(h,J.FileAcl);id=Id(info);
                        Check(observedIds.Add(id),"SCM journal file identity collision");
                        using(FileStream f=new FileStream(h,FileAccess.ReadWrite)){
                            f.Write(exactBytes,0,exactBytes.Length);f.Flush(true);
                            Check(Equal(Read(f),exactBytes)&&Id(Inspect(h,false))==id,"exclusive SCM journal write/readback changed");
                        }
                    }
                }finally{LocalFree(sd);}
                SafeFileHandle named=Open(path,false);
                try{
                    FileStream lease=new FileStream(named,FileAccess.Read);
                    try{
                        Check(Id(Inspect(named,false))==id&&Equal(Read(lease),exactBytes),"SCM journal read lease differs");
                        leases.Add(name,lease);ids.Add(name,id);saved.Add(name,(byte[])exactBytes.Clone());
                    }catch{lease.Dispose();throw;}
                }catch{named.Dispose();throw;}
                ReadProtected(binding);RequireAuthenticatedController(binding,next==0);
                next++;return id;
            }catch{failed=true;throw;}
        }
        public void Dispose(){
            if(disposed)return;disposed=true;
            // Never delete evidence or service/account/stage objects here.
            foreach(FileStream f in leases.Values)f.Dispose();leases.Clear();
            if(retainedRoot!=null)retainedRoot.Dispose();
            for(int i=parents.Count-1;i>=0;i--)parents[i].Dispose();parents.Clear();
        }
    }
}
