# Keep stderr attached to the console and propagate the native process exit code.
$ErrorActionPreference = 'Stop'
# Wrapper-only, opt-in measurement; never forward this switch to validate.py.
$timingEnabled = $args -ccontains '--ci-stage-timing'
if ($timingEnabled) {
    $args = @($args | Where-Object { $_ -cne '--ci-stage-timing' })
}
if (($args -contains '--impact-plan') -or ($args -contains '--byte-preflight')) {
    & python "$PSScriptRoot\validate.py" @args
    exit $LASTEXITCODE
}
# All elapsed offsets are in one process-local Stopwatch domain. No queue,
# cross-process critical path or release/dispatch authority is inferred.
$script:ciSpans = @()
$script:ciStage = $null
$completionMarker = $null
$requestedMode = if ($args -contains '--fast') { 'fast' } elseif ($args -contains '--preflight') { 'preflight' } else { 'full' }
if ($timingEnabled) {
    $script:ciClock = [Diagnostics.Stopwatch]::StartNew()
}
function Start-CiStage([string]$id) {
    if ($timingEnabled) {
        $script:ciStage = @{ id = $id; start_ticks = $script:ciClock.ElapsedTicks }
    }
}
function Stop-CiStage([string]$outcome, $exitCode = $null) {
    if ($timingEnabled -and $null -ne $script:ciStage) {
        $script:ciStage.end_ticks = $script:ciClock.ElapsedTicks
        $script:ciStage.outcome = $outcome
        $script:ciStage.exit_code = $exitCode
        $script:ciSpans += $script:ciStage
        $script:ciStage = $null
    }
}
try {
    Start-CiStage 'powershell.parse'
    foreach ($script in Get-ChildItem -LiteralPath $PSScriptRoot -Filter '*.ps1' -File) {
        $tokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile(
            $script.FullName, [ref]$tokens, [ref]$parseErrors
        )
        if ($parseErrors.Count) {
            throw "$($script.Name): $($parseErrors -join [Environment]::NewLine)"
        }
    }
    Stop-CiStage 'ok'
    Start-CiStage 'validate'
    & python "$PSScriptRoot\validate.py" @args
    $validateExit = $LASTEXITCODE
    if ($validateExit -ne 0) {
        Stop-CiStage 'failed' $validateExit
        exit $validateExit
    }
    Stop-CiStage 'ok' $validateExit
    # validate.py can fall back to FULL when --fast encounters a protected or
    # unknown change. Its exit code alone cannot authorize skipping downstream
    # Studio/worker checks. Always retain those existing checks; no duplicate
    # Git scan or stale second plan is used to suppress them.
    Start-CiStage 'studio'
    $repoRoot = Split-Path -Parent $PSScriptRoot
    $studio = Join-Path $repoRoot 'studio'
    $studioStatus = 'SKIP'
    if (Test-Path -LiteralPath (Join-Path $studio 'node_modules')) {
        # Avoid npm.ps1 re-evaluating the caller's expressions in its own scope.
        $npm = if ($env:OS -eq 'Windows_NT') { 'npm.cmd' } else { 'npm' }
        & $npm --prefix $studio run check
        $studioExit = $LASTEXITCODE
        if ($studioExit -ne 0) {
            Stop-CiStage 'failed' $studioExit
            exit $studioExit
        }
        Stop-CiStage 'ok' $studioExit
        $studioStatus = 'PASS'
    } else {
        Write-Host '[SKIP] studio/node_modules missing; run npm --prefix studio ci to enable Studio checks.'
        Stop-CiStage 'skipped'
    }
    Start-CiStage 'worker'
    $node = if ($env:OS -eq 'Windows_NT') { 'node.exe' } else { 'node' }
    & $node --test (Join-Path $repoRoot 'cloud/worker/test/worker.test.mjs')
    $workerExit = $LASTEXITCODE
    if ($workerExit -ne 0) {
        Stop-CiStage 'failed' $workerExit
        exit $workerExit
    }
    Stop-CiStage 'ok' $workerExit
    # This final completion marker is descriptive evidence only, not a release or dispatch gate.
    if (-not ($args -contains '--fast') -and -not ($args -contains '--preflight')) {
        if ($studioStatus -eq 'PASS') {
            $completionMarker = '[LOCAL-CI-COMPLETE] studio=PASS worker=PASS'
        } else {
            $completionMarker = '[LOCAL-CI-INCOMPLETE] studio=SKIP worker=PASS'
        }
    }
    exit $workerExit
} finally {
    if ($timingEnabled) {
        # An exception (e.g. parse failure) is not a successful stage.
        # Timing reporting is optional: never override a native exit or
        # pending original exception if receipt serialization/output fails.
        try {
            Stop-CiStage 'failed'
            $script:ciClock.Stop()
            $receipt = @{
                schema_version = 1; scope = 'WINDOWS_LOCAL_CI_WRAPPER'
                requested_mode = $requestedMode
                tick_frequency = [Diagnostics.Stopwatch]::Frequency
                wall_ticks = $script:ciClock.ElapsedTicks; queue_ticks = $null
                stages = @($script:ciSpans)
                authorizes_dispatch = $false; release_evidence = $false
            }
            Write-Host ('[LOCAL-CI-TIMING] ' + (ConvertTo-Json -InputObject $receipt -Depth 4 -Compress))
        } catch { }
    }
    # Preserve the terminal completion marker used by CI receipt readers.
    # It is set only after every requested stage has finished successfully.
    if ($null -ne $completionMarker) {
        Write-Host $completionMarker
    }
}
