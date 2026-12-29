// Disposable, local-only service/account boundary canary. No real workload.
using System;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.ServiceProcess;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

internal static class BoundaryFixture {
    const uint QuerySync=0x101000, TokenQuery=8, PipeClientAccess=0x00100183;
    const uint PipeMode=15, FirstDuplex=0x00080003, OpenExisting=3, SqosIdentification=0x00110000;
    static readonly IntPtr Invalid=new IntPtr(-1);
    static readonly Encoding ASCII=Encoding.ASCII;
    const string ServicePrefix="AIOSGovernorFixture-", PipePrefix=@"\\.\pipe\aios-governor-service-";
    [StructLayout(LayoutKind.Sequential)] struct FT { public uint low,high; public ulong Value {get {return ((ulong)high<<32)|low;}} }
    [StructLayout(LayoutKind.Sequential)] struct FileInfoNative { public uint attributes; public FT creation,access,write; public uint volume,sizeHigh,sizeLow,links,indexHigh,indexLow; }
    [StructLayout(LayoutKind.Sequential)] struct SA { public int length; public IntPtr descriptor; public int inherit; }
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr OpenProcess(uint a,bool i,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)] static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetFileInformationByHandle(IntPtr h,out FileInfoNative info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool CreateDirectoryW(string path,ref SA sa);
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll",SetLastError=true)] static extern IntPtr LocalFree(IntPtr p);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenProcessToken(IntPtr h,uint a,out IntPtr t);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool GetTokenInformation(IntPtr token,uint kind,out uint value,uint length,out uint returned);
    [DllImport("advapi32.dll")] static extern uint GetSecurityInfo(IntPtr handle,uint objectType,uint information,out IntPtr owner,out IntPtr group,out IntPtr dacl,out IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")] static extern uint SetSecurityInfo(IntPtr handle,uint objectType,uint information,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl);
    [DllImport("advapi32.dll")] static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool OpenThreadToken(IntPtr h,uint a,bool self,out IntPtr t);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool ImpersonateNamedPipeClient(IntPtr h);
    [DllImport("advapi32.dll",SetLastError=true)] static extern bool RevertToSelf();
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s,uint version,out IntPtr sd,out uint size);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateNamedPipeW(string name,uint open,uint mode,uint instances,uint outSize,uint inSize,uint timeout,ref SA sa);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)] static extern IntPtr CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool ConnectNamedPipe(IntPtr h,IntPtr o);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool DisconnectNamedPipe(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeClientProcessId(IntPtr h,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool GetNamedPipeServerProcessId(IntPtr h,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool SetNamedPipeHandleState(IntPtr h,ref uint mode,IntPtr max,IntPtr timeout);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool ReadFile(IntPtr h,byte[] buf,uint capacity,out uint read,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)] static extern bool WriteFile(IntPtr h,byte[] buf,uint size,out uint written,IntPtr overlap);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_open_v2(byte[] path,out IntPtr db,int flags,IntPtr vfs);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_exec(IntPtr db,byte[] sql,IntPtr callback,IntPtr arg,out IntPtr error);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] static extern void sqlite3_free(IntPtr p);
    [DllImport("winsqlite3.dll",CallingConvention=CallingConvention.Cdecl)] static extern int sqlite3_close(IntPtr db);
    static void Check(bool ok) {if(!ok) throw new InvalidOperationException("fixture check failed");}
    static bool Run(string s) {return s!=null && Regex.IsMatch(s,"\\A[0-9a-f]{32}\\z");}
    static bool Sid(string s,bool service) {
        if(s==null || s.Length>80 || !Regex.IsMatch(s,service?"\\AS-1-5-80-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)\\z":"\\AS-1-5-21-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)-(0|[1-9][0-9]*)\\z")) return false;
        if(s=="S-1-5-80-0-0-0-0-0") return false;
        string[] fields=s.Split('-'); uint n; for(int i=4;i<fields.Length;i++) if(!UInt32.TryParse(fields[i],NumberStyles.None,CultureInfo.InvariantCulture,out n)) return false;
        return true;
    }
    static bool Phase(string s) {return s=="before" || s=="after";}
    static uint Pid(string s) {uint n; Check(UInt32.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&n.ToString(CultureInfo.InvariantCulture)==s); return n;}
    static ulong Birth(string s) {ulong n; Check(UInt64.TryParse(s,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&n.ToString(CultureInfo.InvariantCulture)==s); return n;}
    static string Root(string run) {
        Check(Run(run)); string baseDir=Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
        Check(!String.IsNullOrEmpty(baseDir)&&Regex.IsMatch(baseDir,"\\A[A-Za-z]:\\\\")&&!baseDir.StartsWith(@"\\"));
        string full=Path.GetFullPath(Path.Combine(baseDir,ServicePrefix+run));
        Check(Path.GetFileName(full)==ServicePrefix+run); return full;
    }
    static void Direct(string path,bool directory) {
        // Observe the named object itself through a read-attributes handle.
        uint flags=0x00200000|(directory?0x02000000u:0u);
        IntPtr h=CreateFileW(path,0x80,7,IntPtr.Zero,OpenExisting,flags,IntPtr.Zero);Check(h!=Invalid&&h!=IntPtr.Zero);
        try{FileInfoNative info;Check(GetFileInformationByHandle(h,out info));Check((info.attributes&0x400)==0 && ((info.attributes&0x10)!=0)==directory && (directory||info.links==1));}
        finally{CloseHandle(h);}
    }
    static void DirectAncestors(string path){for(DirectoryInfo d=new DirectoryInfo(path);d!=null;d=d.Parent)Direct(d.FullName,true);}
    static void CreateProtected(string run,string sid){
        DirectAncestors(Root(run));IntPtr sd;uint size;Check(ConvertStringSecurityDescriptorToSecurityDescriptorW("O:"+sid+"D:P(A;OICI;FA;;;"+sid+")",1,out sd,out size));
        try{SA sa=new SA{length=Marshal.SizeOf(typeof(SA)),descriptor=sd,inherit=0};Check(CreateDirectoryW(Protected(run),ref sa));}finally{LocalFree(sd);}
    }
    static string Protected(string run) {return Path.Combine(Root(run),"protected");}
    static string Observe(string run) {return Path.Combine(Root(run),"observation");}
    static string Control(string run) {return Path.Combine(Root(run),"control");}
    static string Db(string run) {return Path.Combine(Protected(run),"fixture.sqlite");}
    static string Pipe(string run) {Check(Run(run));return PipePrefix+run;}
    static string EventName(string run,string phase) {Check(Run(run)&&(Phase(phase)||phase=="denied"||phase=="ack"));return @"Global\"+ServicePrefix+run+"-"+phase+"-go";}
    static string Q(string value) {Check(value!=null&&Regex.IsMatch(value,"\\A[A-Za-z0-9_.-]+\\z"));return "\""+value+"\"";}
    static string N(ulong value) {return value.ToString(CultureInfo.InvariantCulture);}
    sealed class Principal {public uint pid;public ulong birth;public string sid;public string Json(){return "{\"sid\":"+Q(sid)+",\"pid\":"+N(pid)+",\"birth\":"+N(birth)+"}";}}
    static string User(IntPtr token) {using(WindowsIdentity id=new WindowsIdentity(token)){Check(id.User!=null);return id.User.Value;}}
    static Principal ObserveProcess(IntPtr h) {
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT(); uint pid=GetProcessId(h); Check(pid!=0&&GetProcessTimes(h,out c,out e,out k,out u)&&c.Value!=0&&WaitForSingleObject(h,0)==258);
        IntPtr token; Check(OpenProcessToken(h,TokenQuery,out token)); string sid;
        try {sid=User(token);} finally {CloseHandle(token);}
        FT c2=new FT(); Check(GetProcessId(h)==pid&&GetProcessTimes(h,out c2,out e,out k,out u)&&c2.Value==c.Value&&WaitForSingleObject(h,0)==258);
        return new Principal{pid=pid,birth=c.Value,sid=sid};
    }
    static bool Same(Principal a,Principal b){return a.pid==b.pid&&a.birth==b.birth&&a.sid==b.sid;}
    static Principal Self(string sid,bool standard=false) {
        IntPtr h=OpenProcess(QuerySync,false,(uint)Process.GetCurrentProcess().Id);Check(h!=IntPtr.Zero);
        try{Principal p=ObserveProcess(h);Check(p.sid==sid&&Same(p,ObserveProcess(h)));if(standard){IntPtr token;Check(OpenProcessToken(h,TokenQuery,out token));try{uint elevation,size;Check(GetTokenInformation(token,20,out elevation,4,out size)&&size==4&&elevation==0);using(WindowsIdentity id=new WindowsIdentity(token)){Check(!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator));}}finally{CloseHandle(token);}}return p;}finally{CloseHandle(h);}
    }
    static uint PeerPid(IntPtr pipe,bool server){uint pid;Check(server?GetNamedPipeClientProcessId(pipe,out pid):GetNamedPipeServerProcessId(pipe,out pid));Check(pid!=0);return pid;}
    static Principal PinnedPeer(IntPtr pipe,bool server,uint pid,ulong birth,string sid){
        Check(PeerPid(pipe,server)==pid);IntPtr h=OpenProcess(QuerySync,false,pid);Check(h!=IntPtr.Zero);
        try {Principal p=ObserveProcess(h);Check(p.pid==pid&&p.birth==birth&&p.sid==sid&&Same(p,ObserveProcess(h))&&PeerPid(pipe,server)==pid);return p;}
        finally {CloseHandle(h);}
    }
    static void NoThreadToken(){IntPtr token; if(OpenThreadToken(GetCurrentThread(),TokenQuery,true,out token)){CloseHandle(token);throw new InvalidOperationException("unexpected thread token");}Check(Marshal.GetLastWin32Error()==1008);}
    static RawAcl ObjectDacl(IntPtr handle){
        IntPtr owner,group,dacl,sacl,descriptor;
        Check(GetSecurityInfo(handle,6,4,out owner,out group,out dacl,out sacl,out descriptor)==0&&descriptor!=IntPtr.Zero);
        try{uint len=GetSecurityDescriptorLength(descriptor);Check(len>0&&len<=8192);byte[] data=new byte[len];Marshal.Copy(descriptor,data,0,data.Length);RawAcl acl=new RawSecurityDescriptor(data,0).DiscretionaryAcl;Check(acl!=null&&acl.Count<=32);return acl;}
        finally{LocalFree(descriptor);}
    }
    static byte[] AclBytes(RawAcl acl){byte[] data=new byte[acl.BinaryLength];acl.GetBinaryForm(data,0);return data;}
    static void AddSelfQueryAce(IntPtr handle,string peer,uint rights){
        // Only this disposable process/token, never another existing object.
        // Preserve the original DACL; append a single exact query-only ACE.
        RawAcl acl=ObjectDacl(handle);SecurityIdentifier id=new SecurityIdentifier(peer);
        foreach(GenericAce entry in acl){KnownAce known=entry as KnownAce;Check(known==null||known.SecurityIdentifier!=id);}
        acl.InsertAce(acl.Count,new CommonAce(AceFlags.None,AceQualifier.AccessAllowed,(int)rights,id,false,null));
        byte[] expected=AclBytes(acl);IntPtr buffer=Marshal.AllocHGlobal(expected.Length);
        try{Marshal.Copy(expected,0,buffer,expected.Length);Check(SetSecurityInfo(handle,6,4,IntPtr.Zero,IntPtr.Zero,buffer,IntPtr.Zero)==0);}
        finally{Marshal.FreeHGlobal(buffer);}
        byte[] actual=AclBytes(ObjectDacl(handle));Check(actual.Length==expected.Length);for(int i=0;i<actual.Length;i++)Check(actual[i]==expected[i]);
    }
    static void AllowFixturePeerQuery(string own,string peer,bool peerService){
        Check(Sid(peer,peerService)&&own!=peer);NoThreadToken();Self(own);
        AddSelfQueryAce(GetCurrentProcess(),peer,QuerySync);
        IntPtr token;Check(OpenProcessToken(GetCurrentProcess(),0x60000|TokenQuery,out token));
        try{AddSelfQueryAce(token,peer,TokenQuery);}finally{CloseHandle(token);}
    }
    static string EffectiveClient(IntPtr pipe){
        NoThreadToken();Check(ImpersonateNamedPipeClient(pipe));string sid;
        try{IntPtr t;Check(OpenThreadToken(GetCurrentThread(),TokenQuery,true,out t));try{using(WindowsIdentity id=new WindowsIdentity(t)){Check(id.ImpersonationLevel==TokenImpersonationLevel.Identification&&id.User!=null);sid=id.User.Value;}}finally{CloseHandle(t);}}
        finally{if(!RevertToSelf()) Environment.FailFast("fixture impersonation revert failed");}
        NoThreadToken();return sid;
    }
    static void WriteReceipt(string run,string name,string text){
        Check(text.Length<=4096&&Regex.IsMatch(name,"\\Aservice-(ready|store|before|after|exchanges-complete|cleanup|error)\\.json\\z"));
        Direct(Observe(run),true);string path=Path.Combine(Observe(run),name);
        using(FileStream f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read)){byte[] b=ASCII.GetBytes(text+"\n");f.Write(b,0,b.Length);f.Flush(true);}
    }
    static void CheckAcl(string path,string sid,bool directory){
        Direct(path,directory);FileSystemSecurity security=directory?(FileSystemSecurity)Directory.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access):File.GetAccessControl(path,AccessControlSections.Owner|AccessControlSections.Access);
        Check(security.GetOwner(typeof(SecurityIdentifier)).Value==sid&&security.AreAccessRulesProtected==directory);
        AuthorizationRuleCollection rules=security.GetAccessRules(true,true,typeof(SecurityIdentifier));Check(rules.Count==1);
        FileSystemAccessRule rule=(FileSystemAccessRule)rules[0];Check(rule.IdentityReference.Value==sid&&rule.AccessControlType==AccessControlType.Allow&&rule.FileSystemRights==FileSystemRights.FullControl&&rule.IsInherited!=directory);
        Check(rule.InheritanceFlags==(directory?(InheritanceFlags.ContainerInherit|InheritanceFlags.ObjectInherit):InheritanceFlags.None)&&rule.PropagationFlags==PropagationFlags.None);
    }
    static byte[] Utf8Z(string s){return Encoding.UTF8.GetBytes(s+"\0");}
    static void Sql(IntPtr db,string sql){IntPtr error;int code=sqlite3_exec(db,Utf8Z(sql),IntPtr.Zero,IntPtr.Zero,out error);if(error!=IntPtr.Zero)sqlite3_free(error);Check(code==0);}
    static IntPtr OpenStore(string run,string storeId,string broker){
        DirectAncestors(Root(run));Direct(Control(run),true);Direct(Observe(run),true);CheckAcl(Protected(run),broker,true);
        Check(Directory.GetFileSystemEntries(Protected(run)).Length==0);IntPtr db=IntPtr.Zero;int rc=sqlite3_open_v2(Utf8Z(Db(run)),out db,6,IntPtr.Zero);
        try{Check(rc==0&&db!=IntPtr.Zero);Sql(db,"PRAGMA journal_mode=DELETE;PRAGMA synchronous=FULL;CREATE TABLE fixture_identity(id INTEGER PRIMARY KEY CHECK(id=1),store_id TEXT NOT NULL,marker TEXT NOT NULL);INSERT INTO fixture_identity VALUES(1,'"+storeId+"','baseline');BEGIN IMMEDIATE;UPDATE fixture_identity SET marker='dirty' WHERE id=1;");CheckAcl(Db(run),broker,false);CheckAcl(Db(run)+"-journal",broker,false);Check(new FileInfo(Db(run)+"-journal").Length>0);return db;}
        catch{if(db!=IntPtr.Zero)sqlite3_close(db);throw;}
    }
    static void CloseStore(string run,IntPtr db){
        if(db!=IntPtr.Zero){try{Sql(db,"ROLLBACK;");}finally{Check(sqlite3_close(db)==0);}}
        string root=Protected(run);Direct(root,true);string path=Db(run);string[] files=Directory.GetFileSystemEntries(root);
        foreach(string f in files)Check(String.Equals(f,path,StringComparison.OrdinalIgnoreCase)||String.Equals(f,path+"-journal",StringComparison.OrdinalIgnoreCase));
        foreach(string f in files){Direct(f,false);File.Delete(f);}Directory.Delete(root,false);Check(!Directory.Exists(root));
    }
    static IntPtr StoreMetadataHandle(string path,bool directory){
        // READ_CONTROL | FILE_READ_ATTRIBUTES only. The controller must
        // duplicate from the independently pinned broker and validate the
        // actual object. No content access, ownership change or ACL widening.
        IntPtr h=CreateFileW(path,0x20080,7,IntPtr.Zero,OpenExisting,0x00200000|(directory?0x02000000u:0u),IntPtr.Zero);
        Check(h!=Invalid&&h!=IntPtr.Zero);return h;
    }
    static IntPtr NewPipe(string run,string broker,string client){
        IntPtr sd;uint size;Check(ConvertStringSecurityDescriptorToSecurityDescriptorW("O:"+broker+"D:P(A;;GA;;;"+broker+")(A;;0x00100183;;;"+client+")",1,out sd,out size));
        try{SA sa=new SA{length=Marshal.SizeOf(typeof(SA)),descriptor=sd,inherit=0};IntPtr h=CreateNamedPipeW(Pipe(run),FirstDuplex,PipeMode,1,128,128,0,ref sa);Check(h!=Invalid&&h!=IntPtr.Zero);return h;}
        finally{LocalFree(sd);}
    }
    static void Pause(Stopwatch clock,long end,ManualResetEvent stop){Check(clock.ElapsedMilliseconds<end&&(stop==null||!stop.WaitOne(0)));Thread.Sleep(10);}
    static void ConnectServer(IntPtr pipe,Stopwatch clock,long end,ManualResetEvent stop){while(true){if(ConnectNamedPipe(pipe,IntPtr.Zero))return;int e=Marshal.GetLastWin32Error();if(e==535)return;Check(e==536);Pause(clock,end,stop);}}
    static string ReadMessage(IntPtr pipe,Stopwatch clock,long end,ManualResetEvent stop){byte[] b=new byte[128];while(true){uint got;if(ReadFile(pipe,b,(uint)b.Length,out got,IntPtr.Zero)){Check(got>0&&got<b.Length);return ASCII.GetString(b,0,(int)got);}int e=Marshal.GetLastWin32Error();Check(e==232||e==536);Pause(clock,end,stop);}}
    static void Send(IntPtr pipe,string text){byte[] data=ASCII.GetBytes(text);uint sent;Check(WriteFile(pipe,data,(uint)data.Length,out sent,IntPtr.Zero)&&sent==data.Length);}
    static string Request(string run,string phase){Check(Run(run)&&Phase(phase));return "AIOS-FIXTURE "+run+" "+phase+"\n";}
    static Principal ReadPin(string run,string phase,string sid){
        string path=Path.Combine(Control(run),"pin-"+phase+".txt");Direct(path,false);byte[] b;using(FileStream f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){Check(f.Length>0&&f.Length<=64);b=new byte[(int)f.Length];Check(f.Read(b,0,b.Length)==b.Length);}
        string text=ASCII.GetString(b);Check(Regex.IsMatch(text,"\\A[1-9][0-9]* [1-9][0-9]*\\n\\z"));string[] fields=text.TrimEnd('\n').Split(' ');return new Principal{pid=Pid(fields[0]),birth=Birth(fields[1]),sid=sid};
    }
    sealed class FixtureService:ServiceBase{
        readonly string run,storeId,broker,client;readonly ManualResetEvent stopping=new ManualResetEvent(false);Thread worker;
        public FixtureService(string r,string s,string b,string c){run=r;storeId=s;broker=b;client=c;ServiceName=ServicePrefix+r;CanStop=true;AutoLog=false;}
        protected override void OnStart(string[] args){Check(args.Length==0);worker=new Thread(Work);worker.IsBackground=true;worker.Start();}
        protected override void OnStop(){stopping.Set();if(worker!=null&&worker!=Thread.CurrentThread)Check(worker.Join(10000));}
        void Work(){IntPtr db=IntPtr.Zero,pipe=Invalid,dirMeta=Invalid,dbMeta=Invalid,journalMeta=Invalid;bool prepared=false,completed=false,clean=false;Stopwatch clock=Stopwatch.StartNew();const long end=120000;
            try{NoThreadToken();Principal self=Self(broker);AllowFixturePeerQuery(broker,client,false);CreateProtected(run,broker);prepared=true;db=OpenStore(run,storeId,broker);pipe=NewPipe(run,broker,client);
                dirMeta=StoreMetadataHandle(Protected(run),true);dbMeta=StoreMetadataHandle(Db(run),false);journalMeta=StoreMetadataHandle(Db(run)+"-journal",false);
                WriteReceipt(run,"service-store.json","{\"run\":"+Q(run)+",\"directory_handle\":"+N((ulong)dirMeta.ToInt64())+",\"sqlite_handle\":"+N((ulong)dbMeta.ToInt64())+",\"journal_handle\":"+N((ulong)journalMeta.ToInt64())+",\"dispatch_allowed\":false}");
                WriteReceipt(run,"service-ready.json","{\"run\":"+Q(run)+",\"store_id\":"+Q(storeId)+",\"service_process\":"+self.Json()+",\"sqlite\":true,\"rollback_journal\":true,\"dispatch_allowed\":false}");
                Principal firstPin=null;foreach(string phase in new string[]{"before","after"}){ConnectServer(pipe,clock,end,stopping);string request=ReadMessage(pipe,clock,end,stopping);Check(request==Request(run,phase));Principal pin=ReadPin(run,phase,client);if(firstPin==null)firstPin=pin;else Check(Same(firstPin,pin));Principal peer=PinnedPeer(pipe,true,pin.pid,pin.birth,client);string effective=EffectiveClient(pipe);Check(effective==client);Check(Same(peer,PinnedPeer(pipe,true,pin.pid,pin.birth,client)));CheckAcl(Db(run),broker,false);CheckAcl(Db(run)+"-journal",broker,false);Send(pipe,"HOLD\n");
                    WriteReceipt(run,"service-"+phase+".json","{\"run\":"+Q(run)+",\"phase\":"+Q(phase)+",\"client_seen_by_server\":"+peer.Json()+",\"effective_client_sid\":"+Q(effective)+",\"response\":\"HOLD\",\"dispatch_allowed\":false}");
                    // Wait for the client to read the response and close before disconnect.
                    byte[] extra=new byte[1];while(true){uint n;bool ok=ReadFile(pipe,extra,1,out n,IntPtr.Zero);if(ok){Check(n==0);}else{int e=Marshal.GetLastWin32Error();if(e==109||e==233)break;Check(e==232);}Pause(clock,end,stopping);}Check(DisconnectNamedPipe(pipe)||Marshal.GetLastWin32Error()==233);
                }completed=true;WriteReceipt(run,"service-exchanges-complete.json","{\"run\":"+Q(run)+",\"exchanges_disconnected\":true,\"dispatch_allowed\":false}");while(!stopping.WaitOne(100)&&clock.ElapsedMilliseconds<end){}
            }catch(Exception){try{WriteReceipt(run,"service-error.json","{\"run\":"+Q(run)+",\"decision\":\"HOLD\"}");}catch{}}
            finally{bool pipeClosed=pipe==Invalid;try{if(pipe!=Invalid){Check(CloseHandle(pipe));pipeClosed=true;}}catch{}bool handlesClosed=true;foreach(IntPtr h in new IntPtr[]{dirMeta,dbMeta,journalMeta})if(h!=Invalid&&!CloseHandle(h))handlesClosed=false;try{if(prepared){CloseStore(run,db);clean=handlesClosed;}else if(db!=IntPtr.Zero)sqlite3_close(db);}catch{}try{WriteReceipt(run,"service-cleanup.json","{\"run\":"+Q(run)+",\"completed\":"+(completed?"true":"false")+",\"protected_absent\":"+(clean?"true":"false")+",\"pipe_closed\":"+(pipeClosed?"true":"false")+",\"decision\":\"HOLD\",\"dispatch_allowed\":false}");}catch{}if(!stopping.WaitOne(0))Stop();}
        }
    }
    static void WaitGo(string run,string phase){using(EventWaitHandle go=EventWaitHandle.OpenExisting(EventName(run,phase),EventWaitHandleRights.Synchronize)){Check(go.WaitOne(30000));}}
    static IntPtr OpenClient(string run){IntPtr h=CreateFileW(Pipe(run),PipeClientAccess,0,IntPtr.Zero,OpenExisting,SqosIdentification,IntPtr.Zero);Check(h!=Invalid&&h!=IntPtr.Zero);uint mode=3;if(!SetNamedPipeHandleState(h,ref mode,IntPtr.Zero,IntPtr.Zero)){CloseHandle(h);throw new InvalidOperationException("fixture pipe mode unavailable");}return h;}
    static void Client(string run,uint pid,ulong birth,string broker,string client){Check(Run(run)&&Sid(broker,true)&&Sid(client,false));NoThreadToken();Principal self=Self(client,true);AllowFixturePeerQuery(client,broker,true);foreach(string phase in new string[]{"before","after"}){WaitGo(run,phase);Check(Same(self,Self(client,true)));IntPtr h=OpenClient(run);try{Principal peer=PinnedPeer(h,false,pid,birth,broker);Send(h,Request(run,phase));Check(ReadMessage(h,Stopwatch.StartNew(),5000,null)=="HOLD\n");Check(Same(peer,PinnedPeer(h,false,pid,birth,broker)));Console.WriteLine("{\"run\":"+Q(run)+",\"phase\":"+Q(phase)+",\"client\":"+self.Json()+",\"server_seen_by_client\":"+peer.Json()+",\"response\":\"HOLD\",\"dispatch_allowed\":false}");Console.Out.Flush();}finally{CloseHandle(h);}}WaitGo(run,"ack");Check(Same(self,Self(client,true)));}
    static int Denial(string path,uint access,uint share,uint flags){IntPtr h=CreateFileW(path,access,share,IntPtr.Zero,OpenExisting,flags,IntPtr.Zero);if(h==Invalid)return Marshal.GetLastWin32Error();if(h!=IntPtr.Zero)CloseHandle(h);return 0;}
    static void Denied(string run,string sid){Check(Run(run)&&Sid(sid,false));NoThreadToken();Principal self=Self(sid,true);WaitGo(run,"denied");int p=Denial(Pipe(run),PipeClientAccess,0,SqosIdentification);int r=Denial(Db(run),0x80000000,7,0);int w=Denial(Db(run),0x40000000,7,0);Console.WriteLine("{\"run\":"+Q(run)+",\"denied_process\":"+self.Json()+",\"pipe_open_error\":"+p+",\"store_read_error\":"+r+",\"store_write_error\":"+w+",\"dispatch_allowed\":false}");Check(p==5&&r==5&&w==5);}
    public static int Main(string[] a){try{if(a.Length==1&&a[0]=="self-check"){Check(Run(new string('a',32))&&!Run("../bad")&&Sid("S-1-5-80-1-2-3-4-5",true)&&!Sid("S-1-5-80-0-0-0-0-0",true)&&!Phase("run"));return 0;}if(a.Length==6&&a[0]=="service"){Check(Run(a[1])&&Run(a[2])&&a[1]!=a[2]&&Sid(a[3],true)&&Sid(a[4],false)&&Sid(a[5],false)&&a[4]!=a[5]);ServiceBase.Run(new FixtureService(a[1],a[2],a[3],a[4]));return 0;}if(a.Length==6&&a[0]=="client"){Client(a[1],Pid(a[2]),Birth(a[3]),a[4],a[5]);return 0;}if(a.Length==3&&a[0]=="denied"){Denied(a[1],a[2]);return 0;}return 2;}catch(Exception){return 1;}}
}
