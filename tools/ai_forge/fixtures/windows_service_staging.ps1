# Source-only fixture helpers. Dot-sourcing defines functions; no provisioning,
# file changes, account/service operations, process launch, or model dispatch.
function Initialize-AiosStageNative {
    if ('AiosGovernorStageNativeV1' -as [type]) { return }
    Add-Type -TypeDefinition @"
using System;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using System.ComponentModel;
public static class AiosGovernorStageNativeV1 {
    [StructLayout(LayoutKind.Sequential)] struct SA {
        public int Length; public IntPtr Descriptor;
        [MarshalAs(UnmanagedType.Bool)] public bool Inherit;
    }
    [StructLayout(LayoutKind.Sequential)] struct FileInfo {
        public uint Attributes; public System.Runtime.InteropServices.ComTypes.FILETIME Created, Accessed, Written;
        public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
    }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string text, uint revision, out IntPtr descriptor, IntPtr size);
    [DllImport("kernel32.dll")] static extern IntPtr LocalFree(IntPtr p);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern bool CreateDirectoryW(string path, ref SA attrs);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, ref SA attrs, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true, EntryPoint="CreateFileW")]
    static extern SafeFileHandle OpenFile(string path, uint access, uint share, IntPtr attrs, uint disposition, uint flags, IntPtr template);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, out FileInfo info);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    static extern uint GetFileAttributesW(string path);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetFileInformationByHandle(SafeFileHandle h, int kind, ref byte disposition, uint size);
    static SA Security(string sddl) {
        IntPtr d;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out d, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return new SA { Length=Marshal.SizeOf(typeof(SA)), Descriptor=d, Inherit=false };
    }
    public static void DirectoryNew(string path, string sddl) {
        SA a=Security(sddl);
        try {
            // CreateDirectoryW returns failure on an existing path, unlike
            // Directory.CreateDirectory, and applies the descriptor atomically.
            if (!CreateDirectoryW(path, ref a)) throw new Win32Exception(Marshal.GetLastWin32Error());
        } finally { LocalFree(a.Descriptor); }
    }
    public static void FileNew(string path, string sddl, byte[] bytes) {
        SA a=Security(sddl);
        try {
            using (SafeFileHandle h=CreateFileW(path, 0x40010000, 0, ref a, 1, 0x00200080, IntPtr.Zero)) {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                using (FileStream f=new FileStream(h, FileAccess.Write)) {
                    try { f.Write(bytes,0,bytes.Length); f.Flush(true); }
                    catch { byte disposition=1; if(!SetFileInformationByHandle(h,4,ref disposition,1)) throw new IOException("owned partial artifact cleanup failed"); throw; }
                }
            }
        } finally { LocalFree(a.Descriptor); }
    }
    static string Identity(SafeFileHandle h, bool directory) {
        FileInfo i;
        if(h.IsInvalid || !GetFileInformationByHandle(h,out i) || (i.Attributes&0x400)!=0 || ((i.Attributes&0x10)!=0)!=directory || (!directory&&i.Links!=1) || (i.IndexHigh==0&&i.IndexLow==0))
            throw new IOException("direct fixture identity unavailable");
        return String.Format(System.Globalization.CultureInfo.InvariantCulture,"{0:x8}:{1:x8}{2:x8}:{3:x8}{4:x8}",i.Volume,i.IndexHigh,i.IndexLow,i.Created.dwHighDateTime,i.Created.dwLowDateTime);
    }
    public static string Pin(string path,bool directory) {
        using(SafeFileHandle h=OpenFile(path,0x80,7,IntPtr.Zero,3,0x00200000|(directory?0x02000000u:0u),IntPtr.Zero)) return Identity(h,directory);
    }
    public static bool IsExactAbsence(uint attrs,int error) {return attrs==UInt32.MaxValue && error==2;}
    public static void RequireAbsent(string path) {
        uint attrs=GetFileAttributesW(path);int error=Marshal.GetLastWin32Error();
        if(!IsExactAbsence(attrs,error)) throw new IOException("exact fixture path absence unverified");
    }
    public static void RemovePinned(string path,bool directory,string expected) {
        using(SafeFileHandle h=OpenFile(path,0x10080,7,IntPtr.Zero,3,0x00200000|(directory?0x02000000u:0u),IntPtr.Zero)) {
            if(Identity(h,directory)!=expected) throw new IOException("owned object identity changed");
            byte disposition=1;
            if(!SetFileInformationByHandle(h,4,ref disposition,1)) throw new Win32Exception(Marshal.GetLastWin32Error());
        }
    }
    public static FileStream OpenDirectRead(string path) {
        SafeFileHandle h=OpenFile(path, 0x80000000, 1, IntPtr.Zero, 3, 0x00200080, IntPtr.Zero);
        if(h.IsInvalid) { int err=Marshal.GetLastWin32Error(); h.Dispose(); throw new Win32Exception(err); }
        FileInfo i;
        if(!GetFileInformationByHandle(h,out i) || (i.Attributes & 0x410)!=0 || i.Links!=1) {
            h.Dispose(); throw new IOException("fixture read requires a direct, single-link file");
        }
        try { return new FileStream(h,FileAccess.Read); } catch { h.Dispose(); throw; }
    }
}
"@ -ErrorAction Stop
}
function Assert-AiosStageAdmin {
    $id=[Security.Principal.WindowsIdentity]::GetCurrent()
    try {
        $p=[Security.Principal.WindowsPrincipal]::new($id)
        if(-not $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Elevated controller required' }
    } finally { $id.Dispose() }
}
function Assert-AiosStagePath([string]$Path,[bool]$Directory) {
    $full=[IO.Path]::GetFullPath($Path)
    if($full -cne $Path -or $full -notmatch '\A[A-Za-z]:\\' -or $full.Substring(2).Contains(':')) { throw 'Canonical local path required' }
    if([IO.DriveInfo]::new([IO.Path]::GetPathRoot($full)).DriveType -ne [IO.DriveType]::Fixed) { throw 'Fixed local drive required' }
    $item=Get-Item -LiteralPath $Path -Force -ErrorAction Stop
    if([bool]$item.PSIsContainer -ne $Directory) { throw 'Unexpected object type' }
    $cursor=$item
    while($null -ne $cursor) {
        if($cursor.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse path rejected' }
        if($cursor -is [IO.FileInfo]) { $cursor=$cursor.Directory } else { $cursor=$cursor.Parent }
    }
}
function Get-AiosStagePlan([string]$Run,[string]$BrokerSid,[string]$ClientSid,[string]$DeniedSid) {
    if($Run -cnotmatch '\A[0-9a-f]{32}\z') { throw 'Invalid run namespace' }
    if($BrokerSid -cnotmatch '\AS-1-5-80-(?:[0-9]+-){4}[0-9]+\z' -or $BrokerSid -eq 'S-1-5-80-0-0-0-0-0') { throw 'Dedicated service SID required' }
    foreach($sid in @($ClientSid,$DeniedSid)) {
        if($sid -cnotmatch '\AS-1-5-21-(?:[0-9]+-){3}[0-9]+\z') { throw 'Local user SID required' }
    }
    if($ClientSid -eq $DeniedSid) { throw 'Distinct client/control SIDs required' }
    foreach($sid in @($BrokerSid,$ClientSid,$DeniedSid)) {
        if([Security.Principal.SecurityIdentifier]::new($sid).Value -cne $sid) { throw 'Noncanonical SID' }
    }
    # Resolve the fixture name independently through Windows SCM tooling.
    # `showsid` is query-only, including when the fixture service is absent.
    $sc=Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    Assert-AiosStagePath $sc $false
    $sidOutput=(& $sc showsid ('AIOSGovernorFixture-'+$Run) 2>&1) -join "`n"
    if($LASTEXITCODE -ne 0){throw 'Fixture service SID unavailable'}
    $sidMatches=[regex]::Matches($sidOutput,'(?<![0-9])S-1-5-80-(?:[0-9]+-){4}[0-9]+(?![0-9-])')
    if($sidMatches.Count -ne 1 -or $sidMatches[0].Value -cne $BrokerSid){throw 'Fixture service SID mismatch'}
    $base=[Environment]::GetFolderPath('CommonApplicationData')
    Assert-AiosStagePath $base $true
    $root=Join-Path $base ('AIOSGovernorFixture-'+$Run)
    # Root service access is traverse/read + FILE_ADD_SUBDIRECTORY only,
    # neither FILE_ADD_FILE nor DELETE_CHILD. Non-inherited; no store grant.
    $rootAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x001200ad;;;$BrokerSid)(A;;0x001000a0;;;$ClientSid)(A;;0x001000a0;;;$DeniedSid)"
    $binaryAcl="O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FRFX;;;$BrokerSid)(A;;FRFX;;;$ClientSid)(A;;FRFX;;;$DeniedSid)"
    # Positive parent may verify the direct directory and traverse to its
    # separately protected handoff; no directory listing or inherited grant.
    $controlAcl="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;$BrokerSid)(A;;0x001000a0;;;$ClientSid)"
    # Create files in observation; modify inherited receipt files only. The
    # service cannot delete or replace the observation directory itself.
    $observationAcl="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x001200ab;;;$BrokerSid)(A;OIIO;0x001301bf;;;$BrokerSid)"
    return [ordered]@{
        root=$root; executable=(Join-Path $root 'fixture.exe')
        control=(Join-Path $root 'control'); observation=(Join-Path $root 'observation')
        protected=(Join-Path $root 'protected')
        root_acl=$rootAcl; executable_acl=$binaryAcl; control_acl=$controlAcl; observation_acl=$observationAcl
    }
}
function Assert-AiosStageAcl([string]$Path,[string]$Expected,[bool]$Directory) {
    Assert-AiosStagePath $Path $Directory
    $actual=Get-Acl -LiteralPath $Path -ErrorAction Stop
    $expectedDescriptor=[Security.AccessControl.RawSecurityDescriptor]::new($Expected)
    $actualDescriptor=[Security.AccessControl.RawSecurityDescriptor]::new($actual.GetSecurityDescriptorBinaryForm(),0)
    if($actualDescriptor.Owner.Value -cne $expectedDescriptor.Owner.Value -or -not $actual.AreAccessRulesProtected) { throw 'Unexpected fixture owner or inheritance' }
    $a=$actualDescriptor.DiscretionaryAcl; $e=$expectedDescriptor.DiscretionaryAcl
    if($null -eq $a -or $a.Count -ne $e.Count) { throw 'Unexpected DACL count' }
    # Order-independent exact raw ACE multiset; masks, SIDs, types and flags
    # are all included. No subset rights checks or localized names.
    $actualAces=@(foreach($ace in $a){$bytes=[byte[]]::new($ace.BinaryLength);$ace.GetBinaryForm($bytes,0);[Convert]::ToBase64String($bytes)})
    $expectedAces=@(foreach($ace in $e){$bytes=[byte[]]::new($ace.BinaryLength);$ace.GetBinaryForm($bytes,0);[Convert]::ToBase64String($bytes)})
    if((($actualAces | Sort-Object -CaseSensitive) -join '|') -cne (($expectedAces | Sort-Object -CaseSensitive) -join '|')) { throw 'Unexpected exact DACL' }
}
function Read-AiosStagePinned([string]$Path,[string]$ExpectedHash) {
    if($ExpectedHash -cnotmatch '\A[0-9a-f]{64}\z') { throw 'Explicit lowercase SHA256 required' }
    Assert-AiosStagePath $Path $false
    $stream=[AiosGovernorStageNativeV1]::OpenDirectRead($Path)
    try {
        if($stream.Length -lt 1 -or $stream.Length -gt 4194304){throw 'Invalid fixture artifact size'}
        $bytes=[byte[]]::new([int]$stream.Length)
        $offset=0
        while($offset -lt $bytes.Length){$n=$stream.Read($bytes,$offset,$bytes.Length-$offset);if($n -le 0){throw 'Short artifact'};$offset+=$n}
        if($stream.ReadByte() -ne -1){throw 'Artifact length changed'}
        $sha=[Security.Cryptography.SHA256]::Create()
        try{$hash=[BitConverter]::ToString($sha.ComputeHash($bytes)).Replace('-','').ToLowerInvariant()}finally{$sha.Dispose()}
        if($hash -cne $ExpectedHash){throw 'Fixture artifact hash mismatch'}
        return ,$bytes
    } finally {$stream.Dispose()}
}
function Assert-AiosStageServiceAbsent([string]$Run) {
    $sc=Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    Assert-AiosStagePath $sc $false
    if(Get-Variable PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue){$PSNativeCommandUseErrorActionPreference=$false}
    $null=& $sc query ('AIOSGovernorFixture-'+$Run) 2>&1
    if($LASTEXITCODE -ne 1060){throw 'Service absence not established'}
}
function Add-AiosStageOwned($Journal,[string]$Path,[bool]$Directory,[string]$Acl) {
    # Only called after successful exclusive creation. Unknown identities are
    # retained for diagnosis, never guessed or removed by path.
    $entry=[ordered]@{path=$Path;directory=$Directory;acl=$Acl;identity=$null}
    $Journal.Add($entry)
    $entry.identity=[AiosGovernorStageNativeV1]::Pin($Path,$Directory)
    Assert-AiosStageAcl $Path $Acl $Directory
}
function Undo-AiosStageOwned([string]$Run,$Journal) {
    Assert-AiosStageServiceAbsent $Run
    for($i=$Journal.Count-1;$i -ge 0;$i--){
        $entry=$Journal[$i]
        if($null -eq $entry.identity){throw 'Owned stage object identity unknown; cleanup HOLD'}
        Assert-AiosStageAcl $entry.path $entry.acl $entry.directory
        [AiosGovernorStageNativeV1]::RemovePinned($entry.path,$entry.directory,$entry.identity)
    }
}
function New-AiosServiceFixtureStage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Run,[Parameter(Mandatory)][string]$BrokerSid,
          [Parameter(Mandatory)][string]$ClientSid,[Parameter(Mandatory)][string]$DeniedSid,
          [Parameter(Mandatory)][string]$BinaryPath,[Parameter(Mandatory)][string]$BinarySHA256)
    $ErrorActionPreference='Stop'
    Assert-AiosStageAdmin
    $plan=Get-AiosStagePlan $Run $BrokerSid $ClientSid $DeniedSid
    if([IO.Path]::GetExtension($BinaryPath) -ine '.exe'){throw 'Exact reviewed EXE required'}
    Initialize-AiosStageNative
    $bytes=Read-AiosStagePinned $BinaryPath $BinarySHA256
    Assert-AiosStageServiceAbsent $Run
    $journal=[Collections.Generic.List[object]]::new()
    # Never reuse, create with explicit ACL atomically, no mutation on collision.
    [AiosGovernorStageNativeV1]::DirectoryNew($plan.root,$plan.root_acl)
    try {
        Add-AiosStageOwned $journal $plan.root $true $plan.root_acl
        [AiosGovernorStageNativeV1]::FileNew($plan.executable,$plan.executable_acl,$bytes)
        Add-AiosStageOwned $journal $plan.executable $false $plan.executable_acl
        $null=Read-AiosStagePinned $plan.executable $BinarySHA256
        [AiosGovernorStageNativeV1]::DirectoryNew($plan.control,$plan.control_acl)
        Add-AiosStageOwned $journal $plan.control $true $plan.control_acl
        [AiosGovernorStageNativeV1]::DirectoryNew($plan.observation,$plan.observation_acl)
        Add-AiosStageOwned $journal $plan.observation $true $plan.observation_acl
        [AiosGovernorStageNativeV1]::RequireAbsent($plan.protected)
        return [ordered]@{scope='staging_only';decision='HOLD';authorizes_dispatch=$false;model_invoked=$false;run=$Run;binary_sha256=$BinarySHA256;protected_absent=$true;owned_objects=$journal.ToArray()}
    } catch {
        $original=$_
        try { Undo-AiosStageOwned $Run $journal } catch { throw "Stage failed; owned partial rollback HOLD: $($_.Exception.Message)" }
        throw $original
    }
}
function Assert-AiosStageOwnedSnapshot($Plan,[string]$BinarySHA256,[object[]]$OwnedObjects) {
    $keys=@('root','executable','control','observation')
    if($null -eq $OwnedObjects -or $OwnedObjects.Count -ne $keys.Count){throw 'Complete retained creation journal required'}
    $seen=[Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
    for($i=0;$i -lt $keys.Count;$i++){
        $key=$keys[$i];$entry=$OwnedObjects[$i]
        if($null -eq $entry -or $entry.path -cne $Plan[$key] -or $entry.acl -cne $Plan[$key+'_acl'] -or
           $entry.directory -isnot [bool] -or $entry.directory -ne ($key -ne 'executable') -or
           $entry.identity -isnot [string] -or $entry.identity -cnotmatch '\A[0-9a-f]{8}:[0-9a-f]{16}:[0-9a-f]{16}\z' -or
           -not $seen.Add($entry.identity)) {throw 'Creation journal does not match exact fixture plan'}
        # Re-open every direct object before relying on any snapshot facts.
        if([AiosGovernorStageNativeV1]::Pin($entry.path,$entry.directory) -cne $entry.identity){throw 'Retained stage identity changed'}
    }
    Assert-AiosStageAcl $Plan.root $Plan.root_acl $true
    Assert-AiosStageAcl $Plan.executable $Plan.executable_acl $false
    $null=Read-AiosStagePinned $Plan.executable $BinarySHA256
    Assert-AiosStageAcl $Plan.control $Plan.control_acl $true
    Assert-AiosStageAcl $Plan.observation $Plan.observation_acl $true
    $expected=@('control','fixture.exe','observation')
    $actual=@(Get-ChildItem -LiteralPath $Plan.root -Force -ErrorAction Stop | ForEach-Object Name | Sort-Object -CaseSensitive)
    if(($actual -join '|') -cne ($expected -join '|')){throw 'Unexpected root entries or protected store remains'}
    [AiosGovernorStageNativeV1]::RequireAbsent($Plan.protected)
    # W3-B verification and W4 cleanup both require no active control/store
    # contents. Controller-owned receipts must already be separately archived.
    foreach($dir in @($Plan.control,$Plan.observation)){
        if(@(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop).Count){throw 'Unexpected control/observation contents'}
    }
    # Re-observe the entire retained identity set after ACL/hash/inventory.
    # This is bounded read-only observation, not an atomic filesystem lock.
    foreach($entry in $OwnedObjects){
        if([AiosGovernorStageNativeV1]::Pin($entry.path,$entry.directory) -cne $entry.identity){throw 'Retained stage identity changed during observation'}
    }
}
function Test-AiosServiceFixtureStage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Run,[Parameter(Mandatory)][string]$BrokerSid,
          [Parameter(Mandatory)][string]$ClientSid,[Parameter(Mandatory)][string]$DeniedSid,
          [Parameter(Mandatory)][string]$BinarySHA256,
          [Parameter(Mandatory)][object[]]$OwnedObjects)
    $ErrorActionPreference='Stop'
    Assert-AiosStageAdmin
    $plan=Get-AiosStagePlan $Run $BrokerSid $ClientSid $DeniedSid
    Initialize-AiosStageNative
    Assert-AiosStageServiceAbsent $Run
    Assert-AiosStageOwnedSnapshot $plan $BinarySHA256 $OwnedObjects
    Assert-AiosStageServiceAbsent $Run
    return [ordered]@{scope='staging_verify_only';decision='HOLD';authorizes_dispatch=$false;model_invoked=$false;run=$Run;binary_sha256=$BinarySHA256;protected_absent=$true;service_absent=$true;control_empty=$true;observation_empty=$true;owned_objects=$OwnedObjects}
}
function Remove-AiosServiceFixtureStage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Run,[Parameter(Mandatory)][string]$BrokerSid,
          [Parameter(Mandatory)][string]$ClientSid,[Parameter(Mandatory)][string]$DeniedSid,
          [Parameter(Mandatory)][string]$BinarySHA256,
          [Parameter(Mandatory)][object[]]$OwnedObjects)
    $ErrorActionPreference='Stop'
    Assert-AiosStageAdmin
    $plan=Get-AiosStagePlan $Run $BrokerSid $ClientSid $DeniedSid
    Initialize-AiosStageNative
    # Only cleanup after independently verified service absence; this helper
    # makes no claims about client/account/process/pipe lifecycle.
    Assert-AiosStageServiceAbsent $Run
    Assert-AiosStageOwnedSnapshot $plan $BinarySHA256 $OwnedObjects
    # No recursion, no takeover, no permission widening. Nonempty directory
    # deletion fails if an object appears after the enumeration.
    Undo-AiosStageOwned $Run $OwnedObjects
    [AiosGovernorStageNativeV1]::RequireAbsent($plan.root)
    return [ordered]@{scope='staging_cleanup_only';decision='HOLD';authorizes_dispatch=$false;model_invoked=$false;run=$Run;root_absent=$true}
}
