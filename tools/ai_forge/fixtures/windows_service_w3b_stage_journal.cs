// Source-only W3-B stage-intent journal. Separate from exact six account
// receipts and two stage-evidence files. Never removes source or itself.
using System;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using Microsoft.Win32.SafeHandles;
using E=FixtureW3BStageEvidence;

internal sealed partial class W3BProtectedBoundaryDraft {
    internal sealed class StageIntentJournal : IDisposable {
        readonly W3BProtectedBoundaryDraft owner;readonly E.Binding binding;
        readonly string root;
        readonly List<AncestorPin> parents=new List<AncestorPin>();
        readonly Dictionary<string,FileStream> leases=new Dictionary<string,FileStream>(StringComparer.Ordinal);
        readonly Dictionary<string,string> ids=new Dictionary<string,string>(StringComparer.Ordinal);
        readonly Dictionary<string,byte[]> saved=new Dictionary<string,byte[]>(StringComparer.Ordinal);
        SafeFileHandle retained;string rootId;byte[] pins;int next;bool failed,disposed;
        string finalHash;
        internal string PathName{get{return root;}}
        internal string RootIdentity{get{Check(next==4&&!failed,"stage journal incomplete");return rootId;}}
        internal string FinalHash{get{Check(next==4&&!failed,"stage journal incomplete");return finalHash;}}
        static readonly string[] Names={"stage-intent.txt","stage-pins.txt","stage-remove-intent.txt","stage-removed.txt"};
        static string Digest(byte[] bytes){using(SHA256 sha=SHA256.Create())return Hex(sha.ComputeHash(bytes));}
        static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
        static string Enc(string s){return Convert.ToBase64String(Encoding.UTF8.GetBytes(s));}
        static byte[] Bytes(string s){byte[] b=new UTF8Encoding(false,true).GetBytes(s);Check(b.Length>0&&b.Length<=Cap,"journal record bound");return b;}
        internal StageIntentJournal(W3BProtectedBoundaryDraft boundary){
            owner=boundary;binding=boundary.binding;root=Path.Combine(binding.Common,"AIOSGovernorStageJournal-"+binding.Run);
            Check(owner.stageJournal==null,"stage journal binding already issued");owner.stageJournal=this;
        }
        void Fresh(){Check(!disposed&&!failed,"stage journal unavailable");owner.RequireFreshAuthenticatedBinding(binding);}
        void VerifyRoot(){
            RecheckAncestors(parents);
            Check(retained!=null&&!retained.IsClosed&&Id(Inspect(retained,true))==rootId,"stage journal root changed");Acl(retained,E.RootAcl);
            using(SafeFileHandle h=Open(root,true))Check(Id(Inspect(h,true))==rootId,"stage journal path changed");
        }
        void VerifyFiles(){
            VerifyRoot();var seen=new HashSet<string>(StringComparer.Ordinal);
            foreach(string path in BoundedEntries(root,4)){
                string name=Path.GetFileName(path);FileStream lease=null;string id=null;byte[] expected=null;
                Check(seen.Add(name)&&leases.TryGetValue(name,out lease)&&ids.TryGetValue(name,out id)&&saved.TryGetValue(name,out expected),"unknown stage journal file");
                Check(Id(Inspect(lease.SafeFileHandle,false))==id&&Equal(Read(lease),expected),"stage journal retained file changed");Acl(lease.SafeFileHandle,E.FileAcl);
                using(SafeFileHandle h=Open(path,false))using(FileStream f=new FileStream(h,FileAccess.Read))Check(Id(Inspect(h,false))==id&&Equal(Read(f),expected),"stage journal named file changed");
            }
            Check(seen.Count==saved.Count&&BoundedEntries(root,4).Count==seen.Count,"stage journal inventory changed");VerifyRoot();
        }
        string Header(string magic){
            return magic+"\nrun "+binding.Run+"\ncontroller_pid "+N(binding.ControllerPid)+"\ncontroller_birth "+N(binding.ControllerBirth)+
                "\nmanifest_sha256 "+binding.ManifestHash+"\nfixture_sha256 "+binding.FixtureHash+"\naccount_journal_identity "+binding.JournalId+
                "\nclient_sid "+binding.ClientSid+"\ndenied_sid "+binding.DeniedSid+"\nbroker_sid "+binding.BrokerSid+"\nstage_root "+Enc(binding.StageRoot)+"\njournal_identity "+rootId+"\n";
        }
        byte[] StagePins(){
            var v=owner.ObserveVerifiedStage(binding);Check(v!=null&&v.Run==binding.Run&&v.Root==binding.StageRoot&&v.BinarySha256==binding.FixtureHash,"native stage verification binding mismatch");
            var p=v.Pins;Check(p!=null&&p.Length==4,"four stage pins required");
            var text=new StringBuilder();foreach(var row in p){
                Check(row!=null&&row.Path!=null&&row.Identity!=null&&row.Acl!=null,"missing stage pin");
                text.Append("object "+Enc(row.Path)+" "+(row.Directory?"directory":"file")+" "+row.Identity+" "+Enc(row.Acl)+"\n");
            }return Bytes(text.ToString());
        }
        void Save(int index,byte[] content){
            Check(index==next&&!failed&&index>=0&&index<Names.Length,"stage journal transition invalid");VerifyFiles();
            string name=Names[index],path=Path.Combine(root,name),id=null;IntPtr sd;uint n;
            Native(ConvertStringSecurityDescriptorToSecurityDescriptorW(E.FileAcl,1,out sd,out n));
            try{
                SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};
                VerifyRoot();using(SafeFileHandle h=CreateFileSecure(path,0xc0020080,0,ref sa,1,0x80200000,IntPtr.Zero)){
                    id=Id(Inspect(h,false));Acl(h,E.FileAcl);
                    using(FileStream f=new FileStream(h,FileAccess.ReadWrite)){f.Write(content,0,content.Length);f.Flush(true);Check(Equal(Read(f),content)&&Id(Inspect(h,false))==id,"journal write/readback mismatch");}
                }
            }finally{LocalFree(sd);}
            SafeFileHandle named=Open(path,false);
            try{FileStream lease=new FileStream(named,FileAccess.Read);try{Check(Id(Inspect(named,false))==id&&Equal(Read(lease),content),"journal read lease differs");leases.Add(name,lease);ids.Add(name,id);saved.Add(name,(byte[])content.Clone());}
                catch{lease.Dispose();throw;}}
            catch{named.Dispose();throw;}
            VerifyFiles();next++;
        }
        internal void RecordIntent(){
            Fresh();Check(next==0&&retained==null,"stage journal already attempted");
            try{
                RetainAncestors(binding.Common,parents);
                Fresh();RecheckAncestors(parents);
                IntPtr sd;uint n;Native(ConvertStringSecurityDescriptorToSecurityDescriptorW(E.RootAcl,1,out sd,out n));
                try{SA sa=new SA{size=Marshal.SizeOf(typeof(SA)),sd=sd,inherit=0};RecheckAncestors(parents);Native(CreateDirectoryW(root,ref sa));}finally{LocalFree(sd);}
                retained=Open(root,true);rootId=Id(Inspect(retained,true));Check(BoundedEntries(root,4).Count==0,"stage journal not empty");
                Save(0,Bytes(Header("AIOS_W3B_STAGE_INTENT_V1")+"decision HOLD\nauthorizes_dispatch false\n"));
            }catch{failed=true;throw;}
        }
        internal void RecordVerifiedPins(){
            Fresh();Check(next==1,"stage intent required");
            try{pins=StagePins();Save(1,Bytes(Header("AIOS_W3B_STAGE_PINS_V1")+"intent_sha256 "+Digest(saved[Names[0]])+"\n"+Encoding.UTF8.GetString(pins)+"decision HOLD\nauthorizes_dispatch false\n"));}
            catch{failed=true;throw;}
        }
        internal void VerifyPinsStillOwned(){
            Fresh();Check(next==2||next==3,"stage pins unavailable");VerifyFiles();Check(Equal(StagePins(),pins),"stage pins changed");
        }
        internal void RecordRemoveIntent(){
            Fresh();Check(next==2,"verified stage pins required");
            try{VerifyPinsStillOwned();Save(2,Bytes(Header("AIOS_W3B_STAGE_REMOVE_INTENT_V1")+"pins_sha256 "+Digest(saved[Names[1]])+"\ndecision HOLD\nauthorizes_dispatch false\n"));}
            catch{failed=true;throw;}
        }
        void RequireStageGone(){
            Check(AccountStatus(binding.Run)==2221&&ServiceError(binding.Run)==1060&&PipeError(binding.Run)==2&&owner.NoFixtureImage(),"run-scoped absence unverified");
            uint attrs=GetFileAttributesW(binding.StageRoot);int error=Marshal.GetLastWin32Error();
            Check(attrs==UInt32.MaxValue&&error==2,"stage root absence unverified");
        }
        internal void RecordRemoved(){
            Fresh();Check(next==3,"stage removal intent required");
            try{
                RequireStageGone();Check(DisposableDeniedAccount.ObserveJournalIdentity(binding.Run)==binding.JournalId,"account journal pin changed before archive");
                var record=Bytes(Header("AIOS_W3B_STAGE_REMOVED_V1")+"remove_intent_sha256 "+Digest(saved[Names[2]])+
                    "\naccount_absent true\nservice_absent true\npipe_absent true\nstage_absent true\nfixture_processes_absent true\ndecision HOLD\nauthorizes_dispatch false\n");
                Save(3,record);RequireStageGone();finalHash=Digest(record);
            }catch{failed=true;throw;}
        }
        internal void VerifyFinal(){
            Fresh();Check(next==4&&finalHash==Digest(saved[Names[3]]),"stage journal final receipt missing");VerifyFiles();
            owner.ObserveFinalAbsence(binding).Verify();owner.VerifyAccountOnlyArchive(binding);
            VerifyFiles();Fresh();
        }
        public void Dispose(){
            if(disposed)return;disposed=true;foreach(FileStream f in leases.Values)f.Dispose();leases.Clear();
            if(retained!=null)retained.Dispose();for(int i=parents.Count-1;i>=0;i--)parents[i].Dispose();parents.Clear();
            // Always retain durable intent/partial pins/receipt files.
        }
    }
}
