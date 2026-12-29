// Source-only cross-elevation fixture bridge. No Main, UAC, account/SCM,
// command execution, dispatch or resource release. Caller provides independent
// process pins from retained launcher handles, not messages from the peer.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Globalization;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using Microsoft.Win32.SafeHandles;

internal sealed class FixtureElevationBridge : IDisposable {
    const uint QuerySync=0x101000, ClientAccess=0x00100183, TokenQuery=8;
    const int FrameLimit=2048;
    const string BA="S-1-5-32-544", SY="S-1-5-18";
    static readonly IntPtr Invalid=new IntPtr(-1);
    internal sealed class Pin {
        internal readonly uint Pid;internal readonly ulong Birth;internal readonly string Sid,Image,Sha256;internal readonly bool Elevated;
        internal Pin(uint pid,ulong birth,string sid,string image,string hash,bool elevated){
            Check(pid!=0&&birth!=0&&hash!=null&&Regex.IsMatch(hash,@"\A[0-9a-f]{64}\z"),"invalid independent process pin");
            Pid=pid;Birth=birth;Sid=UserSid(sid);Image=ExactPath(image);Sha256=hash;Elevated=elevated;
        }
    }
    internal sealed class PositivePin {
        internal readonly uint Pid;internal readonly ulong Birth;
        internal PositivePin(uint pid,ulong birth){Check(pid!=0&&birth!=0,"invalid positive pin");Pid=pid;Birth=birth;}
    }
    [StructLayout(LayoutKind.Sequential)]struct FT{public uint lo,hi;public ulong Value{get{return((ulong)hi<<32)|lo;}}}
    [StructLayout(LayoutKind.Sequential)]struct FI{public uint attrs;public FT c,a,w;public uint volume,high,low,links,idxHigh,idxLow;}
    [StructLayout(LayoutKind.Sequential)]struct SA{public int length;public IntPtr descriptor;public int inherit;}
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr GetCurrentThread();
    [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr OpenProcess(uint a,bool inherit,uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint GetProcessId(IntPtr h);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetProcessTimes(IntPtr h,out FT c,out FT e,out FT k,out FT u);
    [DllImport("kernel32.dll",SetLastError=true)]static extern uint WaitForSingleObject(IntPtr h,uint ms);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool CloseHandle(IntPtr h);
    [DllImport("kernel32.dll")]static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool QueryFullProcessImageNameW(IntPtr h,uint flags,StringBuilder name,ref uint size);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetFileInformationByHandle(SafeFileHandle h,out FI info);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenProcessToken(IntPtr h,uint access,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool OpenThreadToken(IntPtr h,uint access,bool self,out IntPtr token);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool GetTokenInformation(IntPtr token,uint kind,IntPtr data,uint size,out uint needed);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool ImpersonateNamedPipeClient(IntPtr pipe);
    [DllImport("advapi32.dll",SetLastError=true)]static extern bool RevertToSelf();
    [DllImport("advapi32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string s,uint revision,out IntPtr descriptor,IntPtr size);
    [DllImport("advapi32.dll")]static extern uint GetSecurityInfo(IntPtr handle,uint type,uint flags,IntPtr owner,IntPtr group,IntPtr dacl,IntPtr sacl,out IntPtr descriptor);
    [DllImport("advapi32.dll")]static extern uint GetSecurityDescriptorLength(IntPtr descriptor);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr CreateNamedPipeW(string name,uint open,uint mode,uint max,uint outSize,uint inSize,uint timeout,ref SA attrs);
    [DllImport("kernel32.dll",EntryPoint="CreateFileW",CharSet=CharSet.Unicode,ExactSpelling=true,SetLastError=true)]
    static extern IntPtr OpenPipe(string path,uint access,uint share,IntPtr security,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool ConnectNamedPipe(IntPtr pipe,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeClientProcessId(IntPtr pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeServerProcessId(IntPtr pipe,out uint pid);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetNamedPipeHandleState(IntPtr pipe,ref uint mode,IntPtr max,IntPtr timeout);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool GetNamedPipeHandleStateW(IntPtr pipe,out uint state,IntPtr instances,IntPtr max,IntPtr timeout,IntPtr user,uint size);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool ReadFile(IntPtr h,byte[] buf,uint size,out uint read,IntPtr overlap);
    [DllImport("kernel32.dll",SetLastError=true)]static extern bool WriteFile(IntPtr h,byte[] buf,uint size,out uint written,IntPtr overlap);
    readonly string run,name;readonly Pin self,peer;readonly bool server;
    readonly FileStream selfImage,peerImage;
    IntPtr peerHandle,pipe;
    bool disposed,connected;
    int state;
    PositivePin positive; uint receiptBrokerPid; ulong receiptBrokerBirth;
    static void Check(bool condition,string error){if(!condition)throw new InvalidOperationException(error);}
    static void Native(bool condition){if(!condition)throw new Win32Exception(Marshal.GetLastWin32Error());}
    static string N(ulong n){return n.ToString(CultureInfo.InvariantCulture);}
    static string UserSid(string sid){
        Check(sid!=null&&sid.Length<=80&&Regex.IsMatch(sid,@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z")&&new SecurityIdentifier(sid).Value==sid,"invalid user SID");
        return sid;
    }
    static string BrokerSid(string run){
        byte[] digest;using(SHA1 sha=SHA1.Create())digest=sha.ComputeHash(Encoding.Unicode.GetBytes(("AIOSGovernorFixture-"+run).ToUpperInvariant()));
        string sid="S-1-5-80";for(int i=0;i<5;i++){int j=i*4;sid+="-"+N((uint)digest[j]|((uint)digest[j+1]<<8)|((uint)digest[j+2]<<16)|((uint)digest[j+3]<<24));}return sid;
    }
    static string ExactPath(string path){
        Check(path!=null&&Regex.IsMatch(path,@"\A[A-Za-z]:\\")&&path==Path.GetFullPath(path)&&!path.Substring(2).Contains(":")&&new DriveInfo(Path.GetPathRoot(path)).DriveType==DriveType.Fixed,"canonical local executable path required");
        for(DirectoryInfo dir=new FileInfo(path).Directory;dir!=null;dir=dir.Parent){
            using(SafeFileHandle h=CreateFileW(dir.FullName,0x80,7,IntPtr.Zero,3,0x02200000,IntPtr.Zero)){
                Native(!h.IsInvalid);FI info;Native(GetFileInformationByHandle(h,out info));Check((info.attrs&0x410)==0x10,"non-reparse image ancestor required");
            }
        }
        return path;
    }
    static FileStream LockImage(Pin pin){
        SafeFileHandle h=CreateFileW(pin.Image,0x80000000,1,IntPtr.Zero,3,0x00200080,IntPtr.Zero);
        if(h.IsInvalid){int err=Marshal.GetLastWin32Error();h.Dispose();throw new Win32Exception(err);}
        try{
            FI info;Native(GetFileInformationByHandle(h,out info));
            Check((info.attrs&0x410)==0&&info.links==1&&info.high==0&&info.low>0&&info.low<=67108864,"direct bounded single-link image required");
            FileStream stream=new FileStream(h,FileAccess.Read);
            try{using(SHA256 sha=SHA256.Create())Check(BitConverter.ToString(sha.ComputeHash(stream)).Replace("-","").ToLowerInvariant()==pin.Sha256,"image hash mismatch");stream.Position=0;return stream;}
            catch{stream.Dispose();throw;}
        }catch{h.Dispose();throw;}
    }
    static uint TokenUInt(IntPtr token,uint kind){
        IntPtr data=Marshal.AllocHGlobal(4);
        try{uint size;Native(GetTokenInformation(token,kind,data,4,out size));Check(size==4,"invalid token scalar");return unchecked((uint)Marshal.ReadInt32(data));}
        finally{Marshal.FreeHGlobal(data);}
    }
    static uint IntegrityRid(IntPtr token){
        uint size;bool result=GetTokenInformation(token,25,IntPtr.Zero,0,out size);
        Check(!result&&Marshal.GetLastWin32Error()==122&&size>=IntPtr.Size+8&&size<=4096,"invalid token integrity size");
        IntPtr data=Marshal.AllocHGlobal((int)size);
        try{
            uint used;Native(GetTokenInformation(token,25,data,size,out used));
            Check(used<=size&&used>=IntPtr.Size+8,"invalid token integrity length");
            IntPtr sid=Marshal.ReadIntPtr(data);long off=sid.ToInt64()-data.ToInt64();
            Check(off>=IntPtr.Size+4&&off<=used-12,"integrity SID pointer outside buffer");
            Check(Marshal.ReadByte(sid,0)==1&&Marshal.ReadByte(sid,1)==1,"invalid integrity SID structure");
            for(int i=2;i<7;i++)Check(Marshal.ReadByte(sid,i)==0,"invalid integrity authority");
            Check(Marshal.ReadByte(sid,7)==16,"unexpected integrity authority");
            return unchecked((uint)Marshal.ReadInt32(sid,8));
        }finally{Marshal.FreeHGlobal(data);}
    }
    static void NoThreadToken(){
        IntPtr t;if(OpenThreadToken(GetCurrentThread(),TokenQuery,true,out t)){CloseHandle(t);throw new InvalidOperationException("bridge thread already impersonating");}
        Check(Marshal.GetLastWin32Error()==1008,"thread token absence uncertain");
    }
    static void VerifyProcess(IntPtr h,Pin pin){
        FT c=new FT(),e=new FT(),k=new FT(),u=new FT();
        Check(GetProcessId(h)==pin.Pid&&GetProcessTimes(h,out c,out e,out k,out u)&&c.Value==pin.Birth&&WaitForSingleObject(h,0)==258,"bridge process identity changed");
        uint length=4096;StringBuilder path=new StringBuilder((int)length);
        Native(QueryFullProcessImageNameW(h,0,path,ref length));Check(length>0&&length<4096&&String.Equals(path.ToString(),pin.Image,StringComparison.OrdinalIgnoreCase),"bridge process image mismatch");
        IntPtr token;Native(OpenProcessToken(h,TokenQuery,out token));
        try{
            Check(TokenUInt(token,20)==(pin.Elevated?1u:0u)&&IntegrityRid(token)==(pin.Elevated?12288u:8192u),"bridge elevation/integrity mismatch");
            using(WindowsIdentity id=new WindowsIdentity(token)){
                Check(id.User!=null&&id.User.Value==pin.Sid&&new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator)==pin.Elevated,"bridge primary token mismatch");
            }
        }finally{CloseHandle(token);}
        Check(GetProcessId(h)==pin.Pid&&GetProcessTimes(h,out c,out e,out k,out u)&&c.Value==pin.Birth&&WaitForSingleObject(h,0)==258,"bridge process identity changed");
    }
    FixtureElevationBridge(string runId,Pin own,Pin other,bool elevatedServer){
        Check(runId!=null&&Regex.IsMatch(runId,@"\A[0-9a-f]{32}\z")&&own!=null&&other!=null&&own.Pid!=other.Pid&&own.Elevated==elevatedServer&&other.Elevated!=elevatedServer,"bridge role/pins invalid");
        run=runId;self=own;peer=other;server=elevatedServer;name=@"\\.\pipe\aios-fixture-controller-"+run;
        NoThreadToken();VerifyProcess(GetCurrentProcess(),self);
        selfImage=LockImage(self);
        try{
            peerHandle=OpenProcess(QuerySync,false,peer.Pid);Native(peerHandle!=IntPtr.Zero);
            try{VerifyProcess(peerHandle,peer);peerImage=LockImage(peer);}
            catch{CloseHandle(peerHandle);peerHandle=IntPtr.Zero;throw;}
        }catch{selfImage.Dispose();throw;}
    }
    static void ExactPipeAcl(IntPtr h,string normalSid){
        IntPtr sd;uint error=GetSecurityInfo(h,6,5,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,out sd);
        if(error!=0)throw new Win32Exception((int)error);
        try{
            uint length=GetSecurityDescriptorLength(sd);Check(length>=20&&length<=8192,"pipe SD length invalid");
            byte[] data=new byte[(int)length];Marshal.Copy(sd,data,0,data.Length);
            RawSecurityDescriptor raw=new RawSecurityDescriptor(data,0);
            Check(raw.Owner!=null&&raw.Owner.Value==BA&&(raw.ControlFlags&ControlFlags.DiscretionaryAclProtected)!=0&&raw.DiscretionaryAcl!=null&&raw.DiscretionaryAcl.Count==3,"pipe owner/DACL mismatch");
            Dictionary<string,int> seen=new Dictionary<string,int>();
            foreach(GenericAce generic in raw.DiscretionaryAcl){
                CommonAce ace=generic as CommonAce;Check(ace!=null&&ace.AceType==AceType.AccessAllowed&&ace.AceFlags==AceFlags.None&&ace.SecurityIdentifier!=null&&!seen.ContainsKey(ace.SecurityIdentifier.Value),"pipe ACE mismatch");
                seen.Add(ace.SecurityIdentifier.Value,ace.AccessMask);
            }
            Check(seen.ContainsKey(BA)&&seen[BA]==0x1f01ff&&seen.ContainsKey(SY)&&seen[SY]==0x1f01ff&&seen.ContainsKey(normalSid)&&seen[normalSid]==ClientAccess,"unexpected pipe rights");
        }finally{LocalFree(sd);}
    }
    public static FixtureElevationBridge OpenElevatedServer(string run,Pin elevatedController,Pin normalParent){
        FixtureElevationBridge bridge=new FixtureElevationBridge(run,elevatedController,normalParent,true);
        try{
            IntPtr sd;Native(ConvertStringSecurityDescriptorToSecurityDescriptorW("O:BAD:P(A;;0x1f01ff;;;SY)(A;;0x1f01ff;;;BA)(A;;0x00100183;;;"+normalParent.Sid+")",1,out sd,IntPtr.Zero));
            try{SA attrs=new SA{length=Marshal.SizeOf(typeof(SA)),descriptor=sd,inherit=0};bridge.pipe=CreateNamedPipeW(bridge.name,0x00080003,15,1,4096,4096,0,ref attrs);Native(bridge.pipe!=Invalid);}
            finally{LocalFree(sd);}
            ExactPipeAcl(bridge.pipe,normalParent.Sid);
            Stopwatch clock=Stopwatch.StartNew();
            while(clock.ElapsedMilliseconds<30000){
                if(ConnectNamedPipe(bridge.pipe,IntPtr.Zero)){bridge.connected=true;break;}
                int err=Marshal.GetLastWin32Error();if(err==535){bridge.connected=true;break;}Check(err==536,"pipe connect failed");Thread.Sleep(10);
            }
            Check(bridge.connected,"bridge client timeout");bridge.VerifyPeer();return bridge;
        }catch{bridge.Dispose();throw;}
    }
    public static FixtureElevationBridge OpenNormalClient(string run,Pin normalParent,Pin elevatedController){
        FixtureElevationBridge bridge=new FixtureElevationBridge(run,normalParent,elevatedController,false);
        try{
            Stopwatch clock=Stopwatch.StartNew();
            while(clock.ElapsedMilliseconds<30000){
                // SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION; no create-instance.
                bridge.pipe=OpenPipe(bridge.name,ClientAccess,0,IntPtr.Zero,3,0x00110000,IntPtr.Zero);
                if(bridge.pipe!=Invalid){bridge.connected=true;break;}
                int err=Marshal.GetLastWin32Error();Check(err==2||err==231,"bridge open denied or uncertain");Thread.Sleep(10);
            }
            Check(bridge.connected,"bridge server timeout");
            uint mode=3;Native(SetNamedPipeHandleState(bridge.pipe,ref mode,IntPtr.Zero,IntPtr.Zero));
            bridge.VerifyPeer();return bridge;
        }catch{bridge.Dispose();throw;}
    }
    void VerifyPeer(){
        Check(!disposed&&connected&&pipe!=Invalid&&pipe!=IntPtr.Zero,"bridge not connected");
        NoThreadToken();uint actual,mode;
        Native(GetNamedPipeHandleStateW(pipe,out mode,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,IntPtr.Zero,0));Check((mode&3)==3,"bridge not nonblocking message mode");
        Native(server?GetNamedPipeClientProcessId(pipe,out actual):GetNamedPipeServerProcessId(pipe,out actual));Check(actual==peer.Pid,"bridge peer PID mismatch");
        VerifyProcess(peerHandle,peer);VerifyProcess(GetCurrentProcess(),self);
        Native(server?GetNamedPipeClientProcessId(pipe,out actual):GetNamedPipeServerProcessId(pipe,out actual));Check(actual==peer.Pid,"bridge peer PID changed");
    }
    void VerifyEffectiveNormal(){
        // Dedicated controller process only. Revert uncertainty requires
        // terminating it; outer independent recovery must record HOLD and
        // reconcile any provisioned resources. Never call in a shared host.
        NoThreadToken();if(!ImpersonateNamedPipeClient(pipe)){int error=Marshal.GetLastWin32Error();RequireRevertedThread();throw new Win32Exception(error);}
        try{
            IntPtr token;Native(OpenThreadToken(GetCurrentThread(),TokenQuery,true,out token));
            try{using(WindowsIdentity id=new WindowsIdentity(token)){Check(id.ImpersonationLevel==TokenImpersonationLevel.Identification&&id.User!=null&&id.User.Value==peer.Sid,"bridge effective client mismatch");}}
            finally{CloseHandle(token);}
        }finally{if(!RevertToSelf())Environment.FailFast("bridge identification reversion failed");RequireRevertedThread();}
    }
    static void RequireRevertedThread(){try{NoThreadToken();}catch{Environment.FailFast("bridge thread token absence uncertain");}}
    void WriteFrame(string message){
        VerifyPeer();Check(message!=null&&message.Length>0&&message.Length<FrameLimit&&Regex.IsMatch(message,@"\A[ -~]+\z"),"invalid fixed bridge frame");
        byte[] bytes=Encoding.ASCII.GetBytes(message+"\n");Stopwatch clock=Stopwatch.StartNew();
        while(clock.ElapsedMilliseconds<15000){
            uint n;bool ok=WriteFile(pipe,bytes,(uint)bytes.Length,out n,IntPtr.Zero);
            if(ok&&n==bytes.Length){VerifyPeer();return;}
            Check(n==0&&(ok||Marshal.GetLastWin32Error()==232),"partial bridge frame write");Thread.Sleep(10);
        }
        throw new TimeoutException("bridge write timeout");
    }
    string ReadFrame(int timeout=15000){
        Check(timeout==15000||timeout==25000||timeout==90000,"unsupported bridge timeout");VerifyPeer();byte[] bytes=new byte[FrameLimit];Stopwatch clock=Stopwatch.StartNew();
        while(clock.ElapsedMilliseconds<timeout){
            uint n;bool ok=ReadFile(pipe,bytes,(uint)bytes.Length,out n,IntPtr.Zero);
            if(ok){
                Check(n>1&&n<FrameLimit&&bytes[n-1]==10,"invalid bridge frame size/terminator");
                for(int i=0;i<n-1;i++)Check(bytes[i]>=32&&bytes[i]<=126,"bridge frame contains invalid bytes");
                if(server)VerifyEffectiveNormal();
                VerifyPeer();return Encoding.ASCII.GetString(bytes,0,(int)n-1);
            }
            Check(Marshal.GetLastWin32Error()==232,"bridge read denied, disconnected or oversized");Thread.Sleep(10);
        }
        throw new TimeoutException("bridge read timeout");
    }
    void RequireState(int expected,bool sendingServer){Check(state==expected&&server==sendingServer,"bridge protocol role/state mismatch");}
    void SendFixed(int expected,bool sendingServer,string value){RequireState(expected,sendingServer);WriteFrame(value+" "+run);state++;}
    void ReceiveFixed(int expected,bool sendingServer,string value,int timeout=15000){RequireState(expected,!sendingServer);Check(ReadFrame(timeout)==value+" "+run,"unexpected fixed bridge record");state++;}
    public void ControllerReady(){SendFixed(0,true,"READY");}
    public void ParentWaitReady(){ReceiveFixed(0,true,"READY");}
    public void ParentHello(){SendFixed(1,false,"HELLO");}
    public void ControllerWaitHello(){ReceiveFixed(1,false,"HELLO");}
    // READY/HELLO authenticate transport before provisioning. The controller
    // separately prepares verified handoff and unsignaled GO gates, then alone
    // triggers the positive launch; never infer readiness from HELLO.
    public void ControllerPositiveRequest(){SendFixed(2,true,"POSITIVE_REQUEST");}
    public void ParentWaitPositiveRequest(){ReceiveFixed(2,true,"POSITIVE_REQUEST",90000);}
    static uint Pid(string x){uint n;Check(UInt32.TryParse(x,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&N(n)==x,"invalid positive PID");return n;}
    static ulong Birth(string x){ulong n;Check(UInt64.TryParse(x,NumberStyles.None,CultureInfo.InvariantCulture,out n)&&n>0&&N(n)==x,"invalid positive birth");return n;}
    public void ParentPositiveStarted(uint pid,ulong birth){
        RequireState(3,false);Check(pid!=self.Pid&&pid!=peer.Pid,"positive child PID conflicts");positive=new PositivePin(pid,birth);
        WriteFrame("POSITIVE_STARTED "+run+" "+N(pid)+" "+N(birth));state++;
    }
    public PositivePin ControllerWaitPositive(){
        RequireState(3,true);Match m=Regex.Match(ReadFrame(),@"\APOSITIVE_STARTED ([0-9a-f]{32}) ([0-9]{1,10}) ([0-9]{1,20})\z");
        Check(m.Success&&m.Groups[1].Value==run,"invalid positive pin record");positive=new PositivePin(Pid(m.Groups[2].Value),Birth(m.Groups[3].Value));
        Check(positive.Pid!=self.Pid&&positive.Pid!=peer.Pid,"positive child PID conflicts");state++;return positive;
    }
    public void ControllerBefore(){SendFixed(4,true,"BEFORE_REQUEST");}
    public void ParentWaitBefore(){ReceiveFixed(4,true,"BEFORE_REQUEST");}
    public void ControllerAfter(){SendFixed(6,true,"AFTER_REQUEST");}
    public void ParentWaitAfter(){ReceiveFixed(6,true,"AFTER_REQUEST",25000);}
    static string Principal(string sid,uint pid,ulong birth){return "{\"sid\":\""+sid+"\",\"pid\":"+N(pid)+",\"birth\":"+N(birth)+"}";}
    string ExactReceipt(string phase,uint brokerPid,ulong brokerBirth){
        Check(positive!=null&&brokerPid!=0&&brokerBirth!=0&&brokerPid!=self.Pid&&brokerPid!=peer.Pid&&brokerPid!=positive.Pid,"invalid broker independent pin");
        if(receiptBrokerPid==0){receiptBrokerPid=brokerPid;receiptBrokerBirth=brokerBirth;}
        else Check(receiptBrokerPid==brokerPid&&receiptBrokerBirth==brokerBirth,"broker pin changed between phases");
        string normal=server?peer.Sid:self.Sid;
        return FormatPositiveReceipt(run,phase,normal,positive.Pid,positive.Birth,brokerPid,brokerBirth);
    }
    // Pure formatter and exact pair validator share the live bridge schema.
    // No pipe, process, UAC, account or SCM operation occurs here.
    internal static string FormatPositiveReceipt(string run,string phase,string normalSid,uint positivePid,ulong positiveBirth,uint brokerPid,ulong brokerBirth){
        Check(run!=null&&Regex.IsMatch(run,@"\A[0-9a-f]{32}\z")&&(phase=="before"||phase=="after")&&positivePid!=0&&positiveBirth!=0&&brokerPid!=0&&brokerBirth!=0&&positivePid!=brokerPid,"invalid receipt pins");
        Check(normalSid!=null&&normalSid.Length<=80&&Regex.IsMatch(normalSid,@"\AS-1-5-21-(?:0|[1-9][0-9]*)(?:-(?:0|[1-9][0-9]*)){3}\z"),"invalid receipt client SID");
        string[] fields=normalSid.Split('-');
        for(int i=4;i<fields.Length;i++){uint value;Check(UInt32.TryParse(fields[i],NumberStyles.None,CultureInfo.InvariantCulture,out value),"invalid receipt SID subauthority");}
        return "{\"run\":\""+run+"\",\"phase\":\""+phase+"\",\"client\":"+Principal(normalSid,positivePid,positiveBirth)+",\"server_seen_by_client\":"+Principal(BrokerSid(run),brokerPid,brokerBirth)+",\"response\":\"HOLD\",\"dispatch_allowed\":false}";
    }
    internal static bool ValidateReceiptPair(string run,string normalSid,uint positivePid,ulong positiveBirth,uint brokerPid,ulong brokerBirth,string before,string after){
        if(before==null||after==null||before.Length>1024||after.Length>1024)return false;
        try{
            return before==FormatPositiveReceipt(run,"before",normalSid,positivePid,positiveBirth,brokerPid,brokerBirth)
                &&after==FormatPositiveReceipt(run,"after",normalSid,positivePid,positiveBirth,brokerPid,brokerBirth);
        }catch(InvalidOperationException){return false;}
    }
    void ParentReceipt(int expected,string phase,string receipt,uint brokerPid,ulong brokerBirth){
        RequireState(expected,false);Check(receipt==ExactReceipt(phase,brokerPid,brokerBirth),"positive receipt not fixed HOLD");WriteFrame(receipt);state++;
    }
    string ControllerReceipt(int expected,string phase,uint brokerPid,ulong brokerBirth){
        RequireState(expected,true);string expectedReceipt=ExactReceipt(phase,brokerPid,brokerBirth),receipt=ReadFrame();Check(receipt==expectedReceipt,"positive receipt not independently matched");state++;return receipt;
    }
    public void ParentBeforeReceipt(string receipt,uint brokerPid,ulong brokerBirth){ParentReceipt(5,"before",receipt,brokerPid,brokerBirth);}
    public string ControllerBeforeReceipt(uint brokerPid,ulong brokerBirth){return ControllerReceipt(5,"before",brokerPid,brokerBirth);}
    public void ParentAfterReceipt(string receipt,uint brokerPid,ulong brokerBirth){ParentReceipt(7,"after",receipt,brokerPid,brokerBirth);}
    public string ControllerAfterReceipt(uint brokerPid,ulong brokerBirth){return ControllerReceipt(7,"after",brokerPid,brokerBirth);}
    public void ControllerAck(){SendFixed(8,true,"ACK");}
    public void ParentWaitAck(){ReceiveFixed(8,true,"ACK");}
    public void ParentExited(){SendFixed(9,false,"EXIT_0");}
    public void ControllerWaitExited(){ReceiveFixed(9,false,"EXIT_0");}
    // The parent remains alive until the controller independently accepts
    // the positive exit and completes the transport. Controller remains alive
    // until the parent reads COMPLETE and disconnects without extra records.
    public void ControllerComplete(){SendFixed(10,true,"COMPLETE");}
    public void ParentWaitComplete(){ReceiveFixed(10,true,"COMPLETE",25000);}
    public void ControllerWaitDisconnect(){
        RequireState(11,true);Stopwatch clock=Stopwatch.StartNew();byte[] bytes=new byte[FrameLimit];
        while(clock.ElapsedMilliseconds<5000){
            uint n;bool ok=ReadFile(pipe,bytes,(uint)bytes.Length,out n,IntPtr.Zero);
            Check(!ok,"unexpected extra bridge message");int error=Marshal.GetLastWin32Error();
            if(error==109||error==233){state++;return;}
            Check(error==232,"bridge disconnect uncertain");Thread.Sleep(10);
        }
        throw new TimeoutException("bridge disconnect not observed");
    }
    // This disposition is protocol-only, not a native evidence receipt; the
    // controller independently owns/verifies positive child and service exits.
    public bool ProtocolComplete {get{return state==(server?12:11);}}
    public void Dispose(){
        if(disposed)return;disposed=true;
        if(pipe!=IntPtr.Zero&&pipe!=Invalid){CloseHandle(pipe);pipe=IntPtr.Zero;}
        if(peerHandle!=IntPtr.Zero){CloseHandle(peerHandle);peerHandle=IntPtr.Zero;}
        selfImage.Dispose();peerImage.Dispose();
    }
}
