<#
Offline two-phase build and protected staging script for scoped_observation.
NEVER launches observer.exe, aios-scope-inert-controller.exe, actor.exe, or
aios-scope-inert-child.exe. Live execution remains a separate owner-gated step.
#>
param(
    [Parameter(Mandatory = $true)][string]$RunId,
    [Parameter(Mandatory = $true)][string]$EnrollmentRecordPath,
    [string]$BuildWorkDir = '',
    [switch]$DryRun
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

function Get-Sha256Hex([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $hash = $sha.ComputeHash($Bytes)
        return ([System.BitConverter]::ToString($hash)).Replace('-', '').ToLowerInvariant()
    } finally {
        $sha.Dispose()
    }
}

function Get-FileSha256Hex([string]$Path) {
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    return Get-Sha256Hex $bytes
}

function Test-NonZeroHex([string]$Value, [int]$Length) {
    if ($Value -cnotmatch ('\A[0-9a-f]{' + $Length + '}\z')) { return $false }
    return ($Value -ne ('0' * $Length))
}

function Test-WindowsSid([string]$Value) {
    if ($Value.Length -lt 14 -or $Value.Length -gt 80) { return $false }
    if ($Value -cnotmatch '\AS-1-5-21-([1-9][0-9]*)-([1-9][0-9]*)-([1-9][0-9]*)-([1-9][0-9]*)\z') {
        return $false
    }
    foreach ($idx in 1, 2, 3, 4) {
        $num = [uint64]0
        if (-not [uint64]::TryParse($Matches[$idx], [ref]$num)) { return $false }
        if ($num -eq 0 -or $num -gt [uint32]::MaxValue) { return $false }
    }
    return $true
}

function Read-EnrollmentRecord([string]$Path) {
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) {
        throw "Enrollment record missing: $Path"
    }
    $bytes = [System.IO.File]::ReadAllBytes($Path)
    if ($bytes.Length -eq 0 -or $bytes.Length -gt 8192) {
        throw 'Enrollment record size out of bounds.'
    }
    if ($bytes.Length -ge 3 -and $bytes[0] -eq 0xEF -and $bytes[1] -eq 0xBB -and $bytes[2] -eq 0xBF) {
        throw 'Enrollment record must not have a UTF-8 BOM.'
    }
    foreach ($b in $bytes) {
        if ($b -eq 0x0D -or $b -eq 0x00) {
            throw 'Enrollment record must use LF-only ASCII without NUL bytes.'
        }
        if ($b -ne 0x0A -and ($b -lt 0x20 -or $b -gt 0x7E)) {
            throw 'Enrollment record contains non-ASCII byte.'
        }
    }
    $text = [System.Text.Encoding]::ASCII.GetString($bytes)
    if (-not $text.EndsWith("`n")) {
        throw 'Enrollment record must end with LF.'
    }
    $lines = $text.Substring(0, $text.Length - 1).Split("`n")
    if ($lines.Length -ne 7) {
        throw 'Enrollment record must have exactly 7 lines.'
    }
    if ($lines[0] -cne 'AIOS_OBSERVATION_ENROLLMENT_V1') { throw 'Bad enrollment header.' }
    if ($lines[1] -cne 'rp aios-observation.localhost') { throw 'Bad enrollment RP.' }
    if (-not $lines[2].StartsWith('owner_sid ')) { throw 'Missing owner_sid.' }
    $ownerSid = $lines[2].Substring(10)
    if (-not (Test-WindowsSid $ownerSid)) { throw "Invalid owner_sid: $ownerSid" }
    if (-not $lines[3].StartsWith('credential_id_hex ')) { throw 'Missing credential_id_hex.' }
    $credHex = $lines[3].Substring(18)
    if ($credHex.Length -lt 2 -or $credHex.Length -gt 2046 -or ($credHex.Length % 2) -ne 0 -or $credHex -cnotmatch '\A[0-9a-f]+\z') {
        throw 'Invalid credential_id_hex.'
    }
    if (-not $lines[4].StartsWith('public_xy_hex ')) { throw 'Missing public_xy_hex.' }
    $xyHex = $lines[4].Substring(14)
    if (-not (Test-NonZeroHex $xyHex 128)) { throw 'Invalid public_xy_hex.' }
    if (-not $lines[5].StartsWith('attestation_fmt ')) { throw 'Missing attestation_fmt.' }
    $fmt = $lines[5].Substring(16)
    if ($fmt -cne 'packed' -and $fmt -cne 'tpm') { throw "Invalid attestation_fmt: $fmt" }
    if (-not $lines[6].StartsWith('record_sha256 ')) { throw 'Missing record_sha256.' }
    $recSha = $lines[6].Substring(14)
    if (-not (Test-NonZeroHex $recSha 64)) { throw 'Invalid record_sha256.' }
    $bodyText = ($lines[0..5] -join "`n") + "`n"
    $computed = Get-Sha256Hex ([System.Text.Encoding]::ASCII.GetBytes($bodyText))
    if ($computed -cne $recSha) {
        throw "Enrollment record_sha256 mismatch: expected $computed got $recSha"
    }
    return @{
        Bytes = $bytes
        OwnerSid = $ownerSid
        AttestationFmt = $fmt
        FileSha256 = (Get-Sha256Hex $bytes)
        RecordSha256 = $recSha
    }
}

function Get-MsvcEnvironment() {
    $pf86 = ${env:ProgramFiles(x86)}
    if (-not $pf86) { throw 'ProgramFiles(x86) unavailable.' }
    $vswhere = Join-Path $pf86 'Microsoft Visual Studio\Installer\vswhere.exe'
    if (-not (Test-Path -LiteralPath $vswhere -PathType Leaf)) {
        throw 'vswhere.exe unavailable.'
    }
    $rawInstall = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
    if ($LASTEXITCODE -ne 0 -or $null -eq $rawInstall) {
        throw 'MSVC x64 installation not found.'
    }
    $install = (@($rawInstall) -join '').Trim()
    if (-not $install) {
        throw 'MSVC x64 installation not found.'
    }
    $vcvars = Join-Path $install 'VC\Auxiliary\Build\vcvars64.bat'
    if (-not (Test-Path -LiteralPath $vcvars -PathType Leaf)) {
        throw 'vcvars64.bat unavailable.'
    }
    $cmd = Join-Path $env:SystemRoot 'System32\cmd.exe'
    $raw = & $cmd /d /s /c ('"' + $vcvars + '" >nul && set')
    if ($LASTEXITCODE -ne 0) { throw 'vcvars64.bat failed.' }
    $psiEnv = @{}
    foreach ($line in $raw) {
        $eq = $line.IndexOf('=')
        if ($eq -gt 0) {
            $psiEnv[$line.Substring(0, $eq)] = $line.Substring($eq + 1)
        }
    }
    return $psiEnv
}

function Format-WinArg([string]$Arg) {
    if ($Arg.Length -gt 0 -and $Arg -notmatch '[\s"]') { return $Arg }
    $sb = New-Object System.Text.StringBuilder
    $null = $sb.Append('"')
    $bs = 0
    foreach ($ch in $Arg.ToCharArray()) {
        if ($ch -eq '\') {
            $bs++
        } elseif ($ch -eq '"') {
            $null = $sb.Append('\', $bs * 2 + 1).Append('"')
            $bs = 0
        } else {
            if ($bs -gt 0) { $null = $sb.Append('\', $bs); $bs = 0 }
            $null = $sb.Append($ch)
        }
    }
    if ($bs -gt 0) { $null = $sb.Append('\', $bs * 2) }
    $null = $sb.Append('"')
    return $sb.ToString()
}

function Invoke-WithEnv([string]$Exe, [string[]]$Arguments, [string]$WorkDir, [hashtable]$EnvMap) {
    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $Exe
    $psi.WorkingDirectory = $WorkDir
    $psi.UseShellExecute = $false
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.EnvironmentVariables.Clear()
    foreach ($k in $EnvMap.Keys) {
        $psi.EnvironmentVariables[$k] = $EnvMap[$k]
    }
    $quoted = @()
    foreach ($a in $Arguments) {
        $quoted += (Format-WinArg $a)
    }
    $psi.Arguments = ($quoted -join ' ')
    $proc = [System.Diagnostics.Process]::Start($psi)
    $outTask = $proc.StandardOutput.ReadToEndAsync()
    $errTask = $proc.StandardError.ReadToEndAsync()
    $proc.WaitForExit()
    $stdout = $outTask.GetAwaiter().GetResult()
    $stderr = $errTask.GetAwaiter().GetResult()
    if ($proc.ExitCode -ne 0) {
        throw "Command failed ($($proc.ExitCode)): $Exe`n$stdout`n$stderr"
    }
    return $stdout
}

function Find-Tool([string]$Name, [hashtable]$EnvMap) {
    $pathVal = $EnvMap['PATH']
    if (-not $pathVal) { $pathVal = $EnvMap['Path'] }
    foreach ($dir in ($pathVal -split ';')) {
        if (-not $dir) { continue }
        $candidate = Join-Path $dir $Name
        if (Test-Path -LiteralPath $candidate -PathType Leaf) { return $candidate }
    }
    throw "Tool not found in MSVC PATH: $Name"
}

function Build-DependencyClosure([string]$Dumpbin, [hashtable]$EnvMap, [string[]]$RootBinaries, [string]$WorkDir) {
    $sys32 = Join-Path $env:SystemRoot 'System32'
    $queue = New-Object System.Collections.Generic.Queue[string]
    $seen = @{}
    foreach ($bin in $RootBinaries) {
        $queue.Enqueue($bin)
    }
    $entries = @{}
    while ($queue.Count -gt 0) {
        $current = $queue.Dequeue()
        $output = Invoke-WithEnv $Dumpbin @('/nologo', '/imports', $current) $WorkDir $EnvMap
        foreach ($line in ($output -split "`r?`n")) {
            if ($line -match '^\s+([A-Za-z0-9._-]+\.dll)\s*$') {
                $dllName = $Matches[1].ToLowerInvariant()
                if ($seen.ContainsKey($dllName)) { continue }
                $seen[$dllName] = $true
                # Virtual API-set forwarders are resolved by Windows loader to real System32 DLLs.
                if ($dllName.StartsWith('api-ms-win-') -or $dllName.StartsWith('ext-ms-win-')) {
                    continue
                }
                $dllPath = Join-Path $sys32 $dllName
                if (Test-Path -LiteralPath $dllPath -PathType Leaf) {
                    $entries[$dllName] = (Get-FileSha256Hex $dllPath)
                    $queue.Enqueue($dllPath)
                }
            }
        }
    }
    $lines = New-Object System.Collections.Generic.List[string]
    foreach ($name in ($entries.Keys | Sort-Object)) {
        $lines.Add($name + ' ' + $entries[$name])
    }
    if ($lines.Count -eq 0) {
        throw 'Empty System32 dependency closure.'
    }
    return ,([System.Text.Encoding]::ASCII.GetBytes(($lines -join "`n") + "`n"))
}

function Write-LfAscii([string]$Path, [string]$Content) {
    $bytes = [System.Text.Encoding]::ASCII.GetBytes($Content)
    [System.IO.File]::WriteAllBytes($Path, $bytes)
}

if (-not (Test-NonZeroHex $RunId 32)) {
    throw 'RunId must be 32 lowercase non-zero hex characters.'
}
$enrollment = Read-EnrollmentRecord $EnrollmentRecordPath
$ownerSid = $enrollment.OwnerSid
$enrollmentSha = $enrollment.FileSha256

$sourceDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$fixturesDir = Split-Path -Parent $sourceDir
if (-not $BuildWorkDir) {
    $BuildWorkDir = Join-Path ([System.IO.Path]::GetTempPath()) ('aios-scope-stage-' + $RunId)
}
if (Test-Path -LiteralPath $BuildWorkDir) {
    throw "BuildWorkDir already exists; refusing to reuse: $BuildWorkDir"
}
$null = New-Item -ItemType Directory -Path $BuildWorkDir

$msvcEnv = Get-MsvcEnvironment
$cl = Find-Tool 'cl.exe' $msvcEnv
$dumpbin = Find-Tool 'dumpbin.exe' $msvcEnv
$compileFlags = @('/nologo', '/std:c++17', '/W4', '/WX', '/EHsc', '/MT', '/guard:cf', '/DUNICODE', '/D_UNICODE', ('/I' + $fixturesDir))
$linkFlags = @('/link', '/SUBSYSTEM:CONSOLE', '/INCREMENTAL:NO', '/OPT:NOREF', '/GUARD:CF', '/DEPENDENTLOADFLAG:0x800', '/DYNAMICBASE', '/NXCOMPAT')

# Phase A: build actor, inert child, and observer host before pinning observer hash.
$actorExe = Join-Path $BuildWorkDir 'actor.exe'
$childExe = Join-Path $BuildWorkDir 'aios-scope-inert-child.exe'
$observerExe = Join-Path $BuildWorkDir 'observer.exe'
$null = Invoke-WithEnv $cl ($compileFlags + @((Join-Path $sourceDir 'actor.cpp'), ('/Fe:' + $actorExe)) + $linkFlags) $BuildWorkDir $msvcEnv
$null = Invoke-WithEnv $cl ($compileFlags + @((Join-Path $sourceDir 'inert_child.cpp'), ('/Fe:' + $childExe)) + $linkFlags) $BuildWorkDir $msvcEnv
$null = Invoke-WithEnv $cl ($compileFlags + @(
    (Join-Path $sourceDir 'observer_host.cpp'),
    (Join-Path $sourceDir 'issuer.cpp'),
    (Join-Path $sourceDir 'enrollment.cpp'),
    (Join-Path $sourceDir 'provisioned_enrollment.cpp'),
    ('/Fe:' + $observerExe)
) + $linkFlags) $BuildWorkDir $msvcEnv

$actorSha = Get-FileSha256Hex $actorExe
$childSha = Get-FileSha256Hex $childExe
$observerSha = Get-FileSha256Hex $observerExe

$closurePath = Join-Path $BuildWorkDir 'dependency-closure.txt'
$closureBytes = Build-DependencyClosure $dumpbin $msvcEnv @($actorExe, $childExe, $observerExe) $BuildWorkDir
[System.IO.File]::WriteAllBytes($closurePath, $closureBytes)
$closureSha = Get-Sha256Hex $closureBytes

# Phase B: build controller pinned to exact Phase A hashes (zero circularity).
$controllerExe = Join-Path $BuildWorkDir 'aios-scope-inert-controller.exe'
$pinDefs = @(
    ('/DAIOS_REVIEWED_RUN=' + $RunId),
    ('/DAIOS_REVIEWED_OWNER=' + $ownerSid),
    ('/DAIOS_REVIEWED_CHILD=' + $childSha),
    ('/DAIOS_REVIEWED_CLOSURE=' + $closureSha),
    ('/DAIOS_REVIEWED_ACTOR=' + $actorSha),
    ('/DAIOS_REVIEWED_OBSERVER=' + $observerSha)
)
$null = Invoke-WithEnv $cl ($compileFlags + $pinDefs + @(
    (Join-Path $sourceDir 'approved_controller.cpp'),
    (Join-Path $sourceDir 'provisioned_deployment.cpp'),
    ('/Fe:' + $controllerExe)
) + $linkFlags) $BuildWorkDir $msvcEnv
$controllerSha = Get-FileSha256Hex $controllerExe

# Recompute closure including controller imports to ensure completeness.
$closureBytes = Build-DependencyClosure $dumpbin $msvcEnv @($actorExe, $childExe, $observerExe, $controllerExe) $BuildWorkDir
$recomputedClosureSha = Get-Sha256Hex $closureBytes
if ($recomputedClosureSha -cne $closureSha) {
    throw 'Controller introduced new System32 DLL imports outside Phase A closure.'
}

$manifestText = "INERT_JOB_PLACEMENT_LIVENESS_ONLY_V2_REVIEW`n" +
    "run $RunId`n" +
    "controller_sha256 $controllerSha`n" +
    "child_sha256 $childSha`n" +
    "dependency_closure_sha256 $closureSha`n"
$manifestPath = Join-Path $BuildWorkDir 'artifact-manifest.txt'
Write-LfAscii $manifestPath $manifestText
$manifestSha = Get-FileSha256Hex $manifestPath

$deploymentText = "AIOS_OBSERVATION_DEPLOYMENT_V1`n" +
    "run $RunId`n" +
    "owner_sid $ownerSid`n" +
    "manifest_sha256 $manifestSha`n" +
    "controller_sha256 $controllerSha`n" +
    "child_sha256 $childSha`n" +
    "closure_sha256 $closureSha`n" +
    "actor_sha256 $actorSha`n" +
    "observer_sha256 $observerSha`n" +
    "enrollment_sha256 $enrollmentSha`n"
$deploymentPath = Join-Path $BuildWorkDir 'deployment-config.txt'
Write-LfAscii $deploymentPath $deploymentText
$deploymentSha = Get-FileSha256Hex $deploymentPath

if ($DryRun) {
    Write-Output "DRY_RUN_COMPLETE run=$RunId owner_sid=$ownerSid work_dir=$BuildWorkDir"
    Write-Output "manifest_sha256=$manifestSha controller_sha256=$controllerSha child_sha256=$childSha"
    Write-Output "closure_sha256=$closureSha actor_sha256=$actorSha observer_sha256=$observerSha"
    Write-Output "enrollment_sha256=$enrollmentSha deployment_config_sha256=$deploymentSha"
    exit 0
}

$identity = [Security.Principal.WindowsIdentity]::GetCurrent()
$principal = New-Object Security.Principal.WindowsPrincipal($identity)
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    throw 'Protected staging requires an elevated Administrator shell.'
}

Add-Type -TypeDefinition @"
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
public static class AiosProtectedStage {
    [StructLayout(LayoutKind.Sequential)] struct SA { public int Length; public IntPtr Descriptor; public bool Inherit; }
    [DllImport("advapi32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool ConvertStringSecurityDescriptorToSecurityDescriptorW(string sddl, uint rev, out IntPtr sd, IntPtr size);
    [DllImport("kernel32.dll", SetLastError=true)] static extern IntPtr LocalFree(IntPtr mem);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool CreateDirectoryW(string path, ref SA sa);
    [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern SafeFileHandle CreateFileW(string path, uint access, uint share, ref SA sa, uint disp, uint flags, IntPtr tpl);
    static SA MakeSa(string sddl) {
        IntPtr d;
        if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl, 1, out d, IntPtr.Zero))
            throw new Win32Exception(Marshal.GetLastWin32Error());
        return new SA { Length=Marshal.SizeOf(typeof(SA)), Descriptor=d, Inherit=false };
    }
    public static void NewDir(string path, string sddl) {
        SA sa = MakeSa(sddl);
        try { if (!CreateDirectoryW(path, ref sa)) throw new Win32Exception(Marshal.GetLastWin32Error()); }
        finally { LocalFree(sa.Descriptor); }
    }
    public static void NewFile(string path, string sddl, byte[] bytes) {
        SA sa = MakeSa(sddl);
        try {
            using (SafeFileHandle h = CreateFileW(path, 0x40010000, 0, ref sa, 1, 0x00200080, IntPtr.Zero)) {
                if (h.IsInvalid) throw new Win32Exception(Marshal.GetLastWin32Error());
                using (FileStream fs = new FileStream(h, FileAccess.Write)) {
                    fs.Write(bytes, 0, bytes.Length);
                    fs.Flush(true);
                }
            }
        } finally { LocalFree(sa.Descriptor); }
    }
}
"@ -ErrorAction Stop

$sddl = 'O:BAD:P(A;;0x1f01ff;;;BA)(A;;0x1f01ff;;;SY)(A;;0x1200a9;;;BU)'
$drive = $env:SystemDrive
$pf = Join-Path $drive 'Program Files'
$pd = Join-Path $drive 'ProgramData'

$hostDir = Join-Path $pf 'AIOSObservationHost'
$actorDir = Join-Path $pf ('AIOSScopedInertConsentActor-' + $RunId)
$canaryDir = Join-Path $pf ('AIOSScopedInertCanary-' + $RunId)
$consentDir = Join-Path $pd ('AIOSScopedInertConsent-' + $RunId)
$enrollDir = Join-Path $pd 'AIOSObservationEnrollment'
$deployDir = Join-Path $pd 'AIOSObservationDeployment'

foreach ($d in @($hostDir, $actorDir, $canaryDir, $consentDir, $enrollDir, $deployDir)) {
    if (Test-Path -LiteralPath $d) { throw "Protected directory already exists; refusing overwrite: $d" }
}

[AiosProtectedStage]::NewDir($hostDir, $sddl)
[AiosProtectedStage]::NewDir($actorDir, $sddl)
[AiosProtectedStage]::NewDir($canaryDir, $sddl)
[AiosProtectedStage]::NewDir($consentDir, $sddl)
[AiosProtectedStage]::NewDir($enrollDir, $sddl)
[AiosProtectedStage]::NewDir($deployDir, $sddl)

[AiosProtectedStage]::NewFile((Join-Path $hostDir 'observer.exe'), $sddl, [System.IO.File]::ReadAllBytes($observerExe))
[AiosProtectedStage]::NewFile((Join-Path $actorDir 'actor.exe'), $sddl, [System.IO.File]::ReadAllBytes($actorExe))
[AiosProtectedStage]::NewFile((Join-Path $canaryDir 'artifact-manifest.txt'), $sddl, [System.IO.File]::ReadAllBytes($manifestPath))
[AiosProtectedStage]::NewFile((Join-Path $canaryDir 'aios-scope-inert-controller.exe'), $sddl, [System.IO.File]::ReadAllBytes($controllerExe))
[AiosProtectedStage]::NewFile((Join-Path $canaryDir 'aios-scope-inert-child.exe'), $sddl, [System.IO.File]::ReadAllBytes($childExe))
[AiosProtectedStage]::NewFile((Join-Path $canaryDir 'dependency-closure.txt'), $sddl, $closureBytes)
[AiosProtectedStage]::NewFile((Join-Path $enrollDir 'owner-enrollment.txt'), $sddl, $enrollment.Bytes)
[AiosProtectedStage]::NewFile((Join-Path $deployDir 'deployment-config.txt'), $sddl, [System.IO.File]::ReadAllBytes($deploymentPath))

$checks = @{
    (Join-Path $hostDir 'observer.exe') = $observerSha
    (Join-Path $actorDir 'actor.exe') = $actorSha
    (Join-Path $canaryDir 'artifact-manifest.txt') = $manifestSha
    (Join-Path $canaryDir 'aios-scope-inert-controller.exe') = $controllerSha
    (Join-Path $canaryDir 'aios-scope-inert-child.exe') = $childSha
    (Join-Path $canaryDir 'dependency-closure.txt') = $closureSha
    (Join-Path $enrollDir 'owner-enrollment.txt') = $enrollmentSha
    (Join-Path $deployDir 'deployment-config.txt') = $deploymentSha
}
foreach ($target in $checks.Keys) {
    $actual = Get-FileSha256Hex $target
    if ($actual -cne $checks[$target]) {
        throw "Staged hash mismatch at ${target}: expected $($checks[$target]) got $actual"
    }
}

Write-Output "STAGED_NOT_LAUNCHED run=$RunId owner_sid=$ownerSid"
Write-Output "manifest_sha256=$manifestSha controller_sha256=$controllerSha child_sha256=$childSha"
Write-Output "closure_sha256=$closureSha actor_sha256=$actorSha observer_sha256=$observerSha"
Write-Output "enrollment_sha256=$enrollmentSha deployment_config_sha256=$deploymentSha"
