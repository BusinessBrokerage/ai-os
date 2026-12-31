// Source-only in-process staging adapter; no Main, no service/account launch.
// The controller must establish authorization, exact principal pins, and
// cleanup prerequisites independently. Compile with the pinned script resource
// and inbox Framework Windows PowerShell assemblies, not PS7.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.IO;
using System.Management.Automation;
using System.Management.Automation.Runspaces;
using System.Reflection;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;

internal sealed class FixedStageHost : IDisposable {
    const string ResourceName="Aios.Governor.Stage.ps1";
    const string ScriptHash="6a492dc09e8c69b36cc462a6b5a62eb2c62fc66d3332712adb70b7753788b1e8";
    readonly string run,broker,client,denied,binary,binaryHash;
    Runspace runspace;
    object[] owned;
    StagePin[] creationPins;
    bool attempted, staged, cleanupAttempted, cleaned, disposed;

    static void Check(bool value,string message) {
        if(!value)throw new InvalidOperationException(message);
    }
    static string Hex(byte[] value) {return BitConverter.ToString(value).Replace("-","").ToLowerInvariant();}
    static byte[] ReadBounded(Stream stream,int max) {
        using(MemoryStream output=new MemoryStream()) {
            byte[] block=new byte[4096];int count;
            while((count=stream.Read(block,0,block.Length))>0){
                Check(output.Length+count<=max,"artifact exceeds bound");output.Write(block,0,count);
            }
            Check(output.Length>0,"empty artifact");return output.ToArray();
        }
    }
    static void VerifyDirectFile(string path,string digest,int max) {
        Check(Path.GetFullPath(path)==path && Regex.IsMatch(path,@"\A[A-Za-z]:\\")
            && new DriveInfo(Path.GetPathRoot(path)).DriveType==DriveType.Fixed,"canonical fixed artifact required");
        FileInfo file=new FileInfo(path);
        Check(file.Exists && (file.Attributes&FileAttributes.ReparsePoint)==0,"direct artifact required");
        for(DirectoryInfo dir=file.Directory;dir!=null;dir=dir.Parent)
            Check(dir.Exists && (dir.Attributes&FileAttributes.ReparsePoint)==0,"direct artifact ancestors required");
        using(FileStream stream=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read))
        using(SHA256 sha=SHA256.Create()) {
            Check(stream.Length>0 && stream.Length<=max,"artifact length outside bound");
            Check(Hex(sha.ComputeHash(stream))==digest,"artifact digest mismatch");
        }
    }
    static string LoadLiteral() {
        Assembly assembly=typeof(FixedStageHost).Assembly;
        using(Stream stream=assembly.GetManifestResourceStream(ResourceName)) {
            Check(stream!=null,"embedded staging literal missing");
            byte[] bytes=ReadBounded(stream,65536);
            using(SHA256 sha=SHA256.Create()) Check(Hex(sha.ComputeHash(bytes))==ScriptHash,"embedded staging digest mismatch");
            return new UTF8Encoding(false,true).GetString(bytes);
        }
    }
    static void CheckAssembly(Type type,string name,string path,string digest) {
        Assembly assembly=type.Assembly;
        Check(assembly.GetName().Name==name && assembly.GetName().Version==new Version(3,0,0,0)
            && String.Equals(assembly.Location,path,StringComparison.OrdinalIgnoreCase)
            && Hex(assembly.GetName().GetPublicKeyToken())=="31bf3856ad364e35",
            "unexpected inbox PowerShell assembly");
        VerifyDirectFile(path,digest,64*1024*1024);
    }
    static InitialSessionState FixedState() {
        Check(Environment.Is64BitOperatingSystem && Environment.Is64BitProcess,"64-bit Windows required");
        string win=Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        string sys=Environment.SystemDirectory;
        string gac=Path.Combine(win,"Microsoft.NET","assembly","GAC_MSIL");
        string[] names={"System.Management.Automation","Microsoft.PowerShell.Commands.Management",
                        "Microsoft.PowerShell.Security","Microsoft.PowerShell.Commands.Utility"};
        Type[] types={typeof(PowerShell),typeof(Microsoft.PowerShell.Commands.GetItemCommand),
            typeof(Microsoft.PowerShell.Commands.GetAclCommand),typeof(Microsoft.PowerShell.Commands.AddTypeCommand)};
        string[] hashes={"da1e7260dbe790cf5ff0106821ce1ff75fb760e03542199d60c66a57b7cd4912",
            "0b7f468db815968d89bd27b9ca1840b96abf6a5c71d29f1ff9ec3c7849ca3ab7",
            "9d24d2a9d3b5326a9bd8fcae8863fa5af32d37d7d0eee175600d7d4e89af8010",
            "78b9a3c5e997665c05f3a40d0887e1e3d35d6cd9f111645a130795e5bd6c852b"};
        for(int i=0;i<names.Length;i++) {
            string path=Path.Combine(gac,names[i],"v4.0_3.0.0.0__31bf3856ad364e35",names[i]+".dll");
            CheckAssembly(types[i],names[i],path,hashes[i]);
        }
        // Start empty: no profile, aliases, startup scripts, module imports,
        // external script/application wildcard, or user module autoload.
        InitialSessionState iss=InitialSessionState.Create();
        iss.LanguageMode=PSLanguageMode.FullLanguage;
        iss.Variables.Add(new SessionStateVariableEntry("PSModuleAutoLoadingPreference","None","fixed stage"));
        iss.Providers.Add(new SessionStateProviderEntry("FileSystem",typeof(Microsoft.PowerShell.Commands.FileSystemProvider),null));
        Add(iss,"Get-Item",typeof(Microsoft.PowerShell.Commands.GetItemCommand));
        Add(iss,"Get-ChildItem",typeof(Microsoft.PowerShell.Commands.GetChildItemCommand));
        Add(iss,"Test-Path",typeof(Microsoft.PowerShell.Commands.TestPathCommand));
        Add(iss,"Join-Path",typeof(Microsoft.PowerShell.Commands.JoinPathCommand));
        Add(iss,"Get-Acl",typeof(Microsoft.PowerShell.Commands.GetAclCommand));
#if !AIOS_W3B_LIFECYCLE
        Add(iss,"Add-Type",typeof(Microsoft.PowerShell.Commands.AddTypeCommand));
#endif
        Add(iss,"Get-Variable",typeof(Microsoft.PowerShell.Commands.GetVariableCommand));
        Add(iss,"Sort-Object",typeof(Microsoft.PowerShell.Commands.SortObjectCommand));
        Add(iss,"ForEach-Object",typeof(Microsoft.PowerShell.Commands.ForEachObjectCommand));
        string sc=Path.Combine(sys,"sc.exe");
        // OS inbox exact path only. The literal invokes query and showsid.
        VerifyDirectFile(sc,"a452bfcb6000d03942ddfaddcda5a7eb121447ed99b1ba090446b4a989f1f7ae",4194304);
        iss.Commands.Add(new SessionStateApplicationEntry(sc));
        return iss;
    }
#if AIOS_W3B_LIFECYCLE
    // Dedicated package build embeds the exact helper source from the existing
    // hash-pinned script. No Add-Type cmdlet or runtime compiler is available.
    static void RequireCompiledHelper(Runspace target) {
        Type expected=typeof(AiosGovernorStageNativeV1);
        Check(expected.FullName=="AiosGovernorStageNativeV1"&&expected.Assembly==typeof(FixedStageHost).Assembly,
            "lifecycle helper must be precompiled into the exact controller image");
        using(PowerShell ps=PowerShell.Create()) {
            ps.Runspace=target;ps.AddScript("('AiosGovernorStageNativeV1' -as [type])",false);
            Collection<PSObject> output=ps.Invoke();
            Check(!ps.HadErrors&&ps.Streams.Error.Count==0&&output.Count==1&&
                Object.ReferenceEquals(output[0].BaseObject,expected),"fixed runspace helper binding unavailable");
        }
    }
    // Future dedicated entry must call before account/stage mutation. Only
    // fixed resource/dependency checks, declaration load and type lookup;
    // no stage function invocation or external command. It is not approval.
    internal static void VerifyLifecyclePreflight() {
        string literal=LoadLiteral();
        using(Runspace probe=RunspaceFactory.CreateRunspace(FixedState())) {
            probe.Open();RequireCompiledHelper(probe);LoadDeclarations(probe,literal);RequireCompiledHelper(probe);
        }
    }
#endif
    static void LoadDeclarations(Runspace target,string literal) {
        using(PowerShell ps=PowerShell.Create()) {
            ps.Runspace=target;ps.AddScript(literal,false); // exact hash-checked declarations only
            Collection<PSObject> output=ps.Invoke();
            Check(!ps.HadErrors&&ps.Streams.Error.Count==0&&output.Count==0,"stage declaration failed");
        }
    }
    static void Add(InitialSessionState iss,string name,Type type) {
        iss.Commands.Add(new SessionStateCmdletEntry(name,type,null));
    }
    static string ExactSid(string sid,bool service){
        string pattern=service?@"\AS-1-5-80-(?:[0-9]+-){4}[0-9]+\z":@"\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z";
        Check(sid!=null && Regex.IsMatch(sid,pattern) && new System.Security.Principal.SecurityIdentifier(sid).Value==sid
              && sid!="S-1-5-80-0-0-0-0-0","invalid principal pin");
        return sid;
    }
    public FixedStageHost(string runId,string brokerSid,string clientSid,string deniedSid,string fixtureBinarySHA256) {
        Check(runId!=null && Regex.IsMatch(runId,@"\A[0-9a-f]{32}\z"),"invalid fixture identity");
        Check(fixtureBinarySHA256!=null && Regex.IsMatch(fixtureBinarySHA256,@"\A[0-9a-f]{64}\z"),"invalid binary pin");
        run=runId;broker=ExactSid(brokerSid,true);client=ExactSid(clientSid,false);denied=ExactSid(deniedSid,false);
        Check(client!=denied,"distinct client and denied principals required");
        binaryHash=fixtureBinarySHA256;
        string image=Assembly.GetExecutingAssembly().Location;
        binary=Path.Combine(Path.GetDirectoryName(image),"fixture.exe"); // fixed sibling, never caller path
        VerifyDirectFile(binary,binaryHash,4194304);
        string script=LoadLiteral();
        try {
            runspace=RunspaceFactory.CreateRunspace(FixedState());runspace.Open();
#if AIOS_W3B_LIFECYCLE
            RequireCompiledHelper(runspace);
#endif
            LoadDeclarations(runspace,script);
#if AIOS_W3B_LIFECYCLE
            RequireCompiledHelper(runspace);
#endif
        } catch { if(runspace!=null)runspace.Dispose();throw; }
    }
    static IDictionary Map(object value) {
        PSObject wrapper=value as PSObject;
        if(wrapper!=null)value=wrapper.BaseObject;
        IDictionary result=value as IDictionary;
        Check(result!=null,"invalid stage receipt shape");return result;
    }
    static bool Text(IDictionary row,string key,string expected) {return row[key] is string && (string)row[key]==expected;}
    static bool Flag(IDictionary row,string key,bool expected) {return row[key] is bool && (bool)row[key]==expected;}
    IDictionary InvokeFixed(bool cleanup) {
        Check(!disposed && runspace!=null,"stage runspace unavailable");
#if AIOS_W3B_LIFECYCLE
        RequireCompiledHelper(runspace);
#endif
        using(PowerShell ps=PowerShell.Create()) {
            ps.Runspace=runspace;
            ps.AddCommand(cleanup?"Remove-AiosServiceFixtureStage":"New-AiosServiceFixtureStage")
                .AddParameter("Run",run).AddParameter("BrokerSid",broker)
                .AddParameter("ClientSid",client).AddParameter("DeniedSid",denied)
                .AddParameter("BinarySHA256",binaryHash);
            if(cleanup) ps.AddParameter("OwnedObjects",owned);
            else ps.AddParameter("BinaryPath",binary);
            Collection<PSObject> output=ps.Invoke();
            Check(!ps.HadErrors && ps.Streams.Error.Count==0 && output.Count==1,"fixed stage call failed");
            IDictionary receipt=Map(output[0]);
            Check(Text(receipt,"scope",cleanup?"staging_cleanup_only":"staging_only")
                && Text(receipt,"run",run) && Text(receipt,"decision","HOLD")
                && Flag(receipt,"authorizes_dispatch",false) && Flag(receipt,"model_invoked",false),
                "stage receipt not exact");
            return receipt;
        }
    }
    public void Stage() {
        Check(!attempted && !disposed,"stage already attempted");attempted=true;
        IDictionary result=InvokeFixed(false);
        object[] entries=result["owned_objects"] as object[];
        // Retain original PowerShell objects even if further receipt validation fails.
        owned=entries;
        Check(entries!=null && entries.Length==4 && Text(result,"binary_sha256",binaryHash)
            && Flag(result,"protected_absent",true),"stage journal missing");
        string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                                 "AIOSGovernorFixture-"+run);
        string[] paths={root,Path.Combine(root,"fixture.exe"),Path.Combine(root,"control"),Path.Combine(root,"observation")};
        StagePin[] snapshots=new StagePin[4];
        for(int i=0;i<entries.Length;i++){
            IDictionary item=Map(entries[i]);
            Check(Text(item,"path",paths[i]) && Flag(item,"directory",i!=1)
                  && item["identity"] is string
                  && Regex.IsMatch((string)item["identity"],@"\A[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}\z"),
                  "stage ownership journal differs");
            // Keep separately immutable values for W3-B verification. The
            // existing W4 Stage/Cleanup ownership objects are not replaced.
            snapshots[i]=new StagePin(paths[i],i!=1,(string)item["identity"],item["acl"] as string);
        }
        creationPins=snapshots;staged=true;
    }
    internal sealed class StagePin {
        internal readonly string Path,Identity,Acl;
        internal readonly bool Directory;
        internal StagePin(string path,bool directory,string identity,string acl) {
            Path=path;Directory=directory;Identity=identity;Acl=acl;
        }
    }
    internal sealed class StageVerification {
        internal readonly string Run,Root,BinarySha256;
        internal readonly bool ProtectedAbsent=true,ServiceAbsent=true,ControlEmpty=true,ObservationEmpty=true;
        internal readonly bool AuthorizesDispatch=false,ModelInvoked=false;
        readonly StagePin[] pins;
        internal StageVerification(string run,string root,string hash,StagePin[] rows) {
            Run=run;Root=root;BinarySha256=hash;pins=(StagePin[])rows.Clone();
        }
        internal StagePin[] Pins {get{return (StagePin[])pins.Clone();}}
    }
    static void ExactKeys(IDictionary row,params string[] names) {
        Check(row!=null&&row.Count==names.Length,"unexpected stage verification receipt fields");
        var expected=new HashSet<string>(names,StringComparer.Ordinal);
        foreach(object key in row.Keys)Check(key is string&&expected.Remove((string)key),"unexpected stage verification key");
        Check(expected.Count==0,"missing stage verification receipt field");
    }
    static bool Identity(string value) {
        return value!=null&&Regex.IsMatch(value,@"\A[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}\z")&&
            value.Substring(9,16)!="0000000000000000"&&value.Substring(26,16)!="0000000000000000";
    }
    static string[] ExactStageAcls(string brokerSid,string clientSid,string deniedSid){
        string b=ExactSid(brokerSid,true),c=ExactSid(clientSid,false),d=ExactSid(deniedSid,false);
        Check(c!=d,"distinct stage principals required");
        const string prefix="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
        const string inherited="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
        return new[]{
            prefix+"(A;;0x001200ad;;;"+b+")(A;;0x001000a0;;;"+c+")(A;;0x001000a0;;;"+d+")",
            prefix+"(A;;FRFX;;;"+b+")(A;;FRFX;;;"+c+")(A;;FRFX;;;"+d+")",
            inherited+"(A;OICI;FRFX;;;"+b+")(A;;0x001000a0;;;"+c+")",
            inherited+"(A;;0x001200ab;;;"+b+")(A;OIIO;0x001301bf;;;"+b+")"
        };
    }
    // Pure closed receipt validator: no PowerShell invocation, filesystem or
    // native observation. Match actual returned receipt to the independent
    // run/principal/artifact pins and immutable creation snapshots.
    internal static StageVerification ValidateVerificationReceipt(IDictionary receipt,StagePin[] original,
        string run,string root,string binaryHash,string brokerSid,string clientSid,string deniedSid) {
        Check(run!=null&&Regex.IsMatch(run,@"\A[0-9a-f]{32}\z")&&run!=new string('0',32)&&
            binaryHash!=null&&Regex.IsMatch(binaryHash,@"\A[0-9a-f]{64}\z"),"invalid stage verification run/artifact pin");
        Check(root!=null&&root.Length<=260&&Regex.IsMatch(root,@"\A[A-Za-z]:\\")&&
            root==Path.GetFullPath(root)&&Path.GetFileName(root)=="AIOSGovernorFixture-"+run,"invalid stage verification root pin");
        Check(original!=null&&original.Length==4,"original four-object stage pin required");
        ExactKeys(receipt,"scope","decision","authorizes_dispatch","model_invoked","run","binary_sha256",
            "protected_absent","service_absent","control_empty","observation_empty","owned_objects");
        Check(Text(receipt,"scope","staging_verify_only")&&Text(receipt,"run",run)&&Text(receipt,"decision","HOLD")&&
            Text(receipt,"binary_sha256",binaryHash)&&Flag(receipt,"authorizes_dispatch",false)&&Flag(receipt,"model_invoked",false)&&
            Flag(receipt,"protected_absent",true)&&Flag(receipt,"service_absent",true)&&Flag(receipt,"control_empty",true)&&
            Flag(receipt,"observation_empty",true),"stage verification receipt mismatch");
        object[] entries=receipt["owned_objects"] as object[];
        Check(entries!=null&&entries.Length==4,"four verified stage objects required");
        string[] paths={root,Path.Combine(root,"fixture.exe"),Path.Combine(root,"control"),Path.Combine(root,"observation")};
        string[] acls=ExactStageAcls(brokerSid,clientSid,deniedSid);
        StagePin[] verified=new StagePin[4];var seen=new HashSet<string>(StringComparer.Ordinal);
        for(int i=0;i<4;i++){
            StagePin pin=original[i];IDictionary row=Map(entries[i]);
            ExactKeys(row,"path","directory","identity","acl");
            Check(pin!=null&&pin.Path==paths[i]&&pin.Directory==(i!=1)&&pin.Acl==acls[i]&&
                Identity(pin.Identity)&&seen.Add(pin.Identity),"invalid or duplicated original stage pin");
            Check(Text(row,"path",paths[i])&&Flag(row,"directory",i!=1)&&Text(row,"identity",pin.Identity)&&Text(row,"acl",acls[i]),
                "verified stage identity or ACL differs");
            verified[i]=new StagePin(paths[i],i!=1,pin.Identity,acls[i]);
        }
        return new StageVerification(run,root,binaryHash,verified);
    }
    // W3-B opt-in component operation only. No replacement of Stage/Cleanup,
    // command name or arbitrary script arguments. A successful response is
    // a bounded observation, not dispatch authority or W4 evidence.
    internal StageVerification VerifyStage() {
        Check(staged&&!cleanupAttempted&&!cleaned&&!disposed&&runspace!=null&&owned!=null&&owned.Length==4&&creationPins!=null,
            "successful retained stage required for verification");
#if AIOS_W3B_LIFECYCLE
        RequireCompiledHelper(runspace);
#endif
        using(PowerShell ps=PowerShell.Create()){
            ps.Runspace=runspace;
            ps.AddCommand("Test-AiosServiceFixtureStage").AddParameter("Run",run).AddParameter("BrokerSid",broker)
                .AddParameter("ClientSid",client).AddParameter("DeniedSid",denied).AddParameter("BinarySHA256",binaryHash)
                .AddParameter("OwnedObjects",owned);
            Collection<PSObject> output=ps.Invoke();
            Check(!ps.HadErrors&&ps.Streams.Error.Count==0&&output.Count==1,"fixed stage verification failed");
            string root=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),"AIOSGovernorFixture-"+run);
            return ValidateVerificationReceipt(Map(output[0]),creationPins,run,root,binaryHash,broker,client,denied);
        }
    }
    // Controller may call only after independently proving its owned service,
    // processes and accounts absent and archiving exact receipts/pins.
    public void Cleanup() {
        Check(attempted && !cleanupAttempted && !cleaned && !disposed && owned!=null && owned.Length==4,"retained stage journal required");
        cleanupAttempted=true;
        IDictionary receipt=InvokeFixed(true);
        Check(Flag(receipt,"root_absent",true),"stage root absence not observed");
        cleaned=true;
    }
    public void Dispose() {
        if(disposed)return;disposed=true;
        // Never implicit cleanup, never discard unresolved evidence as success.
        if(runspace!=null)runspace.Dispose();
    }
}
