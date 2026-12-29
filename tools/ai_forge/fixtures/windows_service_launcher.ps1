# Read-only preparation for future retained positive client launcher.
# Intentionally does not spawn a client or mutate service/account state.
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z')][string]$Run,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-f]{32}\z')][string]$StoreID,
    [Parameter(Mandatory)][ValidatePattern('\A[0-9a-fA-F]{64}\z')][string]$BinarySHA256,
    [Parameter(Mandatory)][string]$BinaryPath,
    [Parameter(Mandatory)][ValidatePattern('\AS-1-5-21-[0-9]+-[0-9]+-[0-9]+-[0-9]+\z')][string]$ExpectedClientSID
)
$ErrorActionPreference='Stop'
Set-StrictMode -Version Latest
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'Windows required' }
if ($Run -cnotmatch '\A[0-9a-f]{32}\z' -or $StoreID -cnotmatch '\A[0-9a-f]{32}\z' -or $Run -ceq $StoreID) { throw 'Distinct lowercase run/store pins required' }
foreach ($part in @($ExpectedClientSID.Split('-') | Select-Object -Last 4)) {
    $number=[uint32]0
    if (-not [uint32]::TryParse($part,[ref]$number) -or $number.ToString([Globalization.CultureInfo]::InvariantCulture) -cne $part) { throw 'Canonical ordinary SID required' }
}

# Fixed query-only declarations; no impersonation, launch or service APIs.
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;
namespace AiosServiceLauncherPrep {
    public static class Native {
        [StructLayout(LayoutKind.Sequential)]
        public struct FileInfo {
            public uint Attributes;
            public uint CreationLow, CreationHigh, AccessLow, AccessHigh, WriteLow, WriteHigh;
            public uint Volume, SizeHigh, SizeLow, Links, IndexHigh, IndexLow;
            public ulong Size { get { return ((ulong)SizeHigh << 32) | SizeLow; } }
            public ulong Index { get { return ((ulong)IndexHigh << 32) | IndexLow; } }
        }
        [DllImport("kernel32.dll", SetLastError=true)]
        private static extern bool GetFileInformationByHandle(SafeFileHandle handle, out FileInfo info);
        [DllImport("advapi32.dll", SetLastError=true)]
        private static extern bool GetTokenInformation(IntPtr token, int kind, IntPtr buffer, uint size, out uint required);
        public static FileInfo ReadFile(SafeFileHandle handle) {
            FileInfo info;
            if (!GetFileInformationByHandle(handle, out info)) throw new Win32Exception(Marshal.GetLastWin32Error());
            return info;
        }
        public static uint ReadTokenUInt(IntPtr token, int kind) {
            IntPtr buffer=Marshal.AllocHGlobal(4);
            try {
                uint needed;
                if (!GetTokenInformation(token,kind,buffer,4,out needed)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (needed!=4) throw new InvalidOperationException("Unexpected token query length");
                return unchecked((uint)Marshal.ReadInt32(buffer));
            } finally { Marshal.FreeHGlobal(buffer); }
        }
        public static string ReadIntegrity(IntPtr token) {
            uint needed;
            if (GetTokenInformation(token,25,IntPtr.Zero,0,out needed) || Marshal.GetLastWin32Error()!=122 || needed<16 || needed>4096)
                throw new InvalidOperationException("Token integrity size unavailable");
            IntPtr buffer=Marshal.AllocHGlobal((int)needed);
            try {
                uint actual;
                if (!GetTokenInformation(token,25,buffer,needed,out actual)) throw new Win32Exception(Marshal.GetLastWin32Error());
                if (actual<16 || actual>needed) throw new InvalidOperationException("Token integrity size changed");
                IntPtr sid=Marshal.ReadIntPtr(buffer);
                long offset=sid.ToInt64()-buffer.ToInt64();
                if (offset<0 || offset>actual-8) throw new InvalidOperationException("Token integrity SID outside buffer");
                byte count=Marshal.ReadByte(sid,1);
                if (offset+8+4L*count>actual) throw new InvalidOperationException("Token integrity SID truncated");
                return new SecurityIdentifier(sid).Value;
            } finally { Marshal.FreeHGlobal(buffer); }
        }
    }
}
'@

function Assert-DirectExecutable([string]$Path) {
    $full=[IO.Path]::GetFullPath($Path)
    if (-not [IO.Path]::IsPathRooted($Path) -or $full -cne $Path -or $full -notmatch '\A[A-Za-z]:\\' -or $full.Substring(2).Contains(':') -or [IO.Path]::GetExtension($full) -ine '.exe') { throw 'Canonical local executable path required' }
    $drive=[IO.DriveInfo]::new([IO.Path]::GetPathRoot($full))
    if ($drive.DriveType -ne [IO.DriveType]::Fixed) { throw 'Fixed local drive required' }
    $item=Get-Item -LiteralPath $full -Force
    if ($item.PSIsContainer -or $item.FullName -cne $full) { throw 'Exact executable object required' }
    $scan=$item
    while ($null -ne $scan) {
        if ($scan.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Reparse path rejected' }
        if ($scan -is [IO.FileInfo]) { $scan=$scan.Directory }
        else { $scan=$scan.Parent }
    }
    return $item
}

# Effective nonadministrator, non-impersonating medium-integrity token.
$threadIdentity=[Security.Principal.WindowsIdentity]::GetCurrent($true)
if ($null -ne $threadIdentity) { $threadIdentity.Dispose(); throw 'Thread impersonation rejected' }
$identity=[Security.Principal.WindowsIdentity]::GetCurrent()
$process=$null; $stream=$null; $hash=$null
try {
    $principal=[Security.Principal.WindowsPrincipal]::new($identity)
    $currentSid=$identity.User.Value
    if ($currentSid -cne $ExpectedClientSID -or $identity.IsSystem -or $identity.IsAnonymous -or $identity.IsGuest -or $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Current ordinary account does not match pin' }
    $elevated=[AiosServiceLauncherPrep.Native]::ReadTokenUInt($identity.Token,20)
    $elevationType=[AiosServiceLauncherPrep.Native]::ReadTokenUInt($identity.Token,18)
    $integrity=[AiosServiceLauncherPrep.Native]::ReadIntegrity($identity.Token)
    if ($elevated -ne 0 -or $elevationType -notin @(1,3) -or $integrity -cne 'S-1-16-8192') { throw 'Expected non-elevated medium-integrity token' }
    $process=[Diagnostics.Process]::GetCurrentProcess()
    $retainedHandle=$process.Handle
    if ($retainedHandle -eq [IntPtr]::Zero -or $process.HasExited) { throw 'Current process identity unavailable' }
    $birth=$process.StartTime.ToUniversalTime().ToFileTimeUtc()
    if ($birth -le 0) { throw 'Creation FILETIME unavailable' }

    $item=Assert-DirectExecutable $BinaryPath
    # FileShare.Read excludes writers and deletion during hash observation;
    # supplied pin is not a protected controller or future launch authority.
    $stream=[IO.File]::Open($item.FullName,[IO.FileMode]::Open,[IO.FileAccess]::Read,[IO.FileShare]::Read)
    $before=[AiosServiceLauncherPrep.Native]::ReadFile($stream.SafeFileHandle)
    if (($before.Attributes -band 0x410) -ne 0 -or $before.Links -ne 1 -or $before.Index -eq 0 -or $before.Size -lt 1 -or $before.Size -gt 4194304 -or $before.Size -ne $stream.Length) { throw 'Executable object outside fixture bounds' }
    $hash=[Security.Cryptography.SHA256]::Create()
    $actual=([BitConverter]::ToString($hash.ComputeHash($stream))).Replace('-','')
    $after=[AiosServiceLauncherPrep.Native]::ReadFile($stream.SafeFileHandle)
    if ($actual -cne $BinarySHA256.ToUpperInvariant() -or $before.Volume -ne $after.Volume -or $before.Index -ne $after.Index -or $before.Size -ne $after.Size -or $before.Links -ne $after.Links -or $before.Attributes -ne $after.Attributes -or $before.WriteLow -ne $after.WriteLow -or $before.WriteHigh -ne $after.WriteHigh) { throw 'Executable hash or identity changed' }
    $null=Assert-DirectExecutable $BinaryPath
    if ($process.HasExited -or $process.StartTime.ToUniversalTime().ToFileTimeUtc() -ne $birth) { throw 'Current process identity changed' }
    [ordered]@{
        scope='read_only_positive_launcher_preparation'
        decision='HOLD'
        authorizes_dispatch=$false
        model_invoked=$false
        dedicated_service_verified=$false
        inventory_verified=$false
        run=$Run
        store_id=$StoreID
        current_non_elevated_medium_token_observed=$true
        current_process=[ordered]@{sid=$currentSid;pid=$process.Id;birth=$birth}
        binary_matches_supplied_pin=$true
        binary_sha256=$actual.ToLowerInvariant()
        binary_size=[int64]$before.Size
        binary_volume_serial=[uint32]$before.Volume
        binary_file_index=$before.Index.ToString([Globalization.CultureInfo]::InvariantCulture)
        protected_controller_provenance_verified=$false
        positive_client_started=$false
        retained_positive_client_handle=$false
        positive_client_verified=$false
        setup_state='PREPARATION_ONLY_NO_CHILD_LAUNCH'
        future_fixed_cli=@('client','<run>','<broker-pid-decimal>','<broker-birth-filetime-decimal>','<broker-service-sid>','<positive-client-sid>')
        blockers=@(
            'protected controller has not supplied authenticated broker PID/birth and exact service identity',
            'staged artifact must be copied under controller-protected root and re-pinned through actual process image',
            'normal parent must persist before UAC, consume protected controller receipt, retain one positive child handle and pin PID/birth for both phases',
            'before-go, after-go and ack-go require independent controller gate verification and bounded cleanup'
        )
    } | ConvertTo-Json -Depth 3 -Compress
} finally {
    if ($null -ne $hash) { $hash.Dispose() }
    if ($null -ne $stream) { $stream.Dispose() }
    if ($null -ne $process) { $process.Dispose() }
    $identity.Dispose()
}
