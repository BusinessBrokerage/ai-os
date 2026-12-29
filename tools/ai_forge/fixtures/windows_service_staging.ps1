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
            using (SafeFileHandle h=CreateFileW(path, 0x40000000, 0, ref a, 1, 0x00200080, IntPtr.Zero)) {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                using (FileStream f=new FileStream(h, FileAccess.Write)) { f.Write(bytes,0,bytes.Length); f.Flush(true); }
            }
        } finally { LocalFree(a.Descriptor); }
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
    $controlAcl="O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FRFX;;;$BrokerSid)"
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
    # Never reuse, create with explicit ACL atomically, no mutation on collision.
    [AiosGovernorStageNativeV1]::DirectoryNew($plan.root,$plan.root_acl)
    try {
        Assert-AiosStageAcl $plan.root $plan.root_acl $true
        [AiosGovernorStageNativeV1]::FileNew($plan.executable,$plan.executable_acl,$bytes)
        Assert-AiosStageAcl $plan.executable $plan.executable_acl $false
        $null=Read-AiosStagePinned $plan.executable $BinarySHA256
        [AiosGovernorStageNativeV1]::DirectoryNew($plan.control,$plan.control_acl)
        [AiosGovernorStageNativeV1]::DirectoryNew($plan.observation,$plan.observation_acl)
        Assert-AiosStageAcl $plan.control $plan.control_acl $true
        Assert-AiosStageAcl $plan.observation $plan.observation_acl $true
        if(Test-Path -LiteralPath $plan.protected){throw 'Protected store must be created by actual service'}
        return [ordered]@{scope='staging_only';decision='HOLD';authorizes_dispatch=$false;model_invoked=$false;run=$Run;binary_sha256=$BinarySHA256;protected_absent=$true}
    } catch {
        # No blind rollback after a partial stage. Cleanup independently
        # validates exact identity/objects; leave evidence for controller.
        throw
    }
}
function Remove-AiosServiceFixtureStage {
    [CmdletBinding()]
    param([Parameter(Mandatory)][string]$Run,[Parameter(Mandatory)][string]$BrokerSid,
          [Parameter(Mandatory)][string]$ClientSid,[Parameter(Mandatory)][string]$DeniedSid,
          [Parameter(Mandatory)][string]$BinarySHA256)
    $ErrorActionPreference='Stop'
    Assert-AiosStageAdmin
    $plan=Get-AiosStagePlan $Run $BrokerSid $ClientSid $DeniedSid
    Initialize-AiosStageNative
    # Only cleanup after independently verified service absence; this helper
    # makes no claims about client/account/process/pipe lifecycle.
    $sc=Join-Path ([Environment]::SystemDirectory) 'sc.exe'
    Assert-AiosStagePath $sc $false
    if(Get-Variable PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue){$PSNativeCommandUseErrorActionPreference=$false}
    $null=& $sc query ('AIOSGovernorFixture-'+$Run) 2>&1
    if($LASTEXITCODE -ne 1060){throw 'Service absence not established'}
    Assert-AiosStageAcl $plan.root $plan.root_acl $true
    Assert-AiosStageAcl $plan.executable $plan.executable_acl $false
    $null=Read-AiosStagePinned $plan.executable $BinarySHA256
    Assert-AiosStageAcl $plan.control $plan.control_acl $true
    Assert-AiosStageAcl $plan.observation $plan.observation_acl $true
    $expected=@('control','fixture.exe','observation')
    $actual=@(Get-ChildItem -LiteralPath $plan.root -Force -ErrorAction Stop | ForEach-Object Name | Sort-Object -CaseSensitive)
    if(($actual -join '|') -cne ($expected -join '|')){throw 'Unexpected root entries or protected store remains; refuse cleanup'}
    # Receipts and pins must first be retained/verified by the separate
    # controller; this helper refuses to delete any of them or unknown files.
    foreach($dir in @($plan.control,$plan.observation)){
        if(@(Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop).Count){throw 'Controller must archive verified exact receipts/pins first'}
    }
    # No recursion, no takeover, no permission widening. Nonempty directory
    # deletion fails if an object appears after the enumeration.
    [IO.Directory]::Delete($plan.control,$false)
    [IO.Directory]::Delete($plan.observation,$false)
    [IO.File]::Delete($plan.executable)
    [IO.Directory]::Delete($plan.root,$false)
    if(Test-Path -LiteralPath $plan.root){throw 'Fixture root remains'}
    return [ordered]@{scope='staging_cleanup_only';decision='HOLD';authorizes_dispatch=$false;model_invoked=$false;run=$Run;root_absent=$true}
}
