# Source-only read-only preflight; never provisions or authorizes a service.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z')][string]$Run,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z')][string]$StoreID,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$SourceSHA256,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$BinarySHA256,
    [Parameter(Mandatory)][string]$SourcePath,
    [Parameter(Mandatory)][string]$BinaryPath
)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($Run -cnotmatch '\A[0-9a-f]{32}\z' -or $StoreID -cnotmatch '\A[0-9a-f]{32}\z' -or $Run -ceq $StoreID) { throw 'Distinct lowercase run/store pins required' }
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows required' }

function Assert-DirectPath([string]$Path, [bool]$Directory) {
    $full = [IO.Path]::GetFullPath($Path)
    if (-not [IO.Path]::IsPathRooted($Path) -or $full -ne $Path -or
        $full -notmatch '\A[A-Za-z]:\\' -or $full.Substring(2).Contains(':')) {
        throw 'Path must be an exact canonical local filesystem path'
    }
    $drive = [IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Fixed local drive required' }
    $item = Get-Item -LiteralPath $full -Force
    if ([bool]$item.PSIsContainer -ne $Directory) { throw 'Wrong path object type' }
    $scan = $item
    while ($null -ne $scan) {
        if ($scan.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse path rejected' }
        if ($scan -is [IO.FileInfo]) { $scan = $scan.Directory }
        else { $scan = $scan.Parent }
    }
    return $item
}

function Assert-PinnedArtifact([string]$Path,[string]$Expected) {
    $item = Assert-DirectPath $Path $false
    if ($item.Length -lt 1 -or $item.Length -gt 4194304) { throw 'Artifact size outside fixture bound' }
    # Re-opened hash is a preflight observation only; future controller must
    # copy to a newly created protected root and rehash under retained handles.
    $stream = [IO.File]::Open($item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::Read)
    $sha = [Security.Cryptography.SHA256]::Create()
    try { $actual = [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '') }
    finally { $sha.Dispose(); $stream.Dispose() }
    if ($actual -cne $Expected.ToUpperInvariant()) { throw 'Artifact hash mismatch' }
    return $actual.ToLowerInvariant()
}

$name = 'AIOSGovernorFixture-' + $Run
# Local SAM names are bounded; refuse even coincidental preexisting collision.
$deniedName = 'AGF' + $Run.Substring(0,16)
$base = [Environment]::GetFolderPath('CommonApplicationData')
$baseItem = Assert-DirectPath $base $true
$root = Join-Path $baseItem.FullName $name
if (Test-Path -LiteralPath $root) { throw 'Fixture root already exists; no reuse' }
$sourceHash = Assert-PinnedArtifact $SourcePath $SourceSHA256
$binaryHash = Assert-PinnedArtifact $BinaryPath $BinarySHA256
if ($SourcePath -eq $BinaryPath -or [IO.Path]::GetExtension($BinaryPath) -ine '.exe' -or
    [IO.Path]::GetExtension($SourcePath) -ine '.cs') { throw 'Distinct C# source and executable required' }

# Native error code, not English/localized text. Unexpected failure is HOLD.
$sc = Join-Path ([Environment]::SystemDirectory) 'sc.exe'
$null = Assert-DirectPath $sc $false
if (Get-Variable PSNativeCommandUseErrorActionPreference -ErrorAction SilentlyContinue) {
    $PSNativeCommandUseErrorActionPreference = $false
}
$null = & $sc query $name 2>&1
if ($LASTEXITCODE -ne 1060) { throw 'Service absent state not established' }
# Require a complete local user query; missing cmdlet or failed enumeration blocks.
$moduleRoot = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules\Microsoft.PowerShell.LocalAccounts'
$localAccounts = Join-Path $moduleRoot 'Microsoft.PowerShell.LocalAccounts.psd1'
if (-not (Test-Path -LiteralPath $localAccounts -PathType Leaf)) {
    $localAccounts = Join-Path $moduleRoot '1.0.0.0\Microsoft.PowerShell.LocalAccounts.psd1'
}
$null = Assert-DirectPath $localAccounts $false
Import-Module -Name $localAccounts -ErrorAction Stop
$accounts = @(Get-LocalUser -ErrorAction Stop)
if (@($accounts | Where-Object { $_.Name -ieq $deniedName }).Count) {
    throw 'Disposable account already exists; no reuse'
}
$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
try {
    $principal = [Security.Principal.WindowsPrincipal]::new($identity)
    $admin = $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    # This is deliberately not a controller or a native evidence receipt.
    [ordered]@{
        scope = 'read_only_native_service_preflight'
        decision = 'HOLD'
        authorizes_dispatch = $false
        model_invoked = $false
        dedicated_service_verified = $false
        inventory_verified = $false
        run = $Run
        store_id = $StoreID
        source_sha256 = $sourceHash
        binary_sha256 = $binaryHash
        fixture_root_absent = $true
        service_absent = $true
        denied_account_absent = $true
        current_admin_role = [bool]$admin
        positive_client_verified = $false
        protected_store_verified = $false
        native_service_binary_identity_verified = $false
        bounded_cleanup_verified = $false
        setup_plan = [ordered]@{
            mode = 'design_only_no_operations'
            service_name = $name
            virtual_account = ('NT SERVICE\' + $name)
            service_type = 'own_process_demand_start'
            local_denied_account = $deniedName
            fixture_root = $root
            protected_store = (Join-Path $root 'protected')
            observation = (Join-Path $root 'observation')
            control = (Join-Path $root 'control')
            pipe_name = ('\\.\pipe\aios-governor-service-' + $Run)
            before_gate = ('Global\' + $name + '-before-go')
            denied_gate = ('Global\' + $name + '-denied-go')
            after_gate = ('Global\' + $name + '-after-go')
            positive_launch = 'normal nonadmin parent retained before UAC; same pinned positive child through both GO phases; final retained-handle check before exit'
            binary_stage = 'create unique ACL-protected root atomically, create-new exact executable under restricted parent, rehash source and executable with retained read handles; pin SCM image and actual process image'
            cleanup = 'only independently pinned service/account/processes; service removes its exact protected objects; refuse extra objects or unverified cleanup'
        }
        unresolved = @(
            'separate nonadmin positive client pinned before elevation',
            'protected staged binary identity and SCM exact image path',
            'cross-principal token query and fixed GO handshake',
            'service-only store ACL and real SQLite journal observation',
            'service-owned protected store cleanup and controller absence proof',
            'explicit approved UAC and host resource check'
        )
    } | ConvertTo-Json -Depth 3 -Compress
} finally {
    $identity.Dispose()
}
