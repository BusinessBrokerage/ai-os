# Keep stderr attached to the console and propagate the native process exit code.
$ErrorActionPreference = 'Stop'
if ($args -contains '--impact-plan') {
    & python "$PSScriptRoot\validate.py" @args
    exit $LASTEXITCODE
}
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
& python "$PSScriptRoot\validate.py" @args
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
# validate.py can fall back to FULL when --fast encounters a protected or
# unknown change. Its exit code alone cannot authorize skipping downstream
# Studio/worker checks. Always retain those existing checks; no duplicate
# Git scan or stale second plan is used to suppress them.
$repoRoot = Split-Path -Parent $PSScriptRoot
$studio = Join-Path $repoRoot 'studio'
$studioStatus = 'SKIP'
if (Test-Path -LiteralPath (Join-Path $studio 'node_modules')) {
    # Avoid npm.ps1 re-evaluating the caller's expressions in its own scope.
    $npm = if ($env:OS -eq 'Windows_NT') { 'npm.cmd' } else { 'npm' }
    & $npm --prefix $studio run check
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
    $studioStatus = 'PASS'
} else {
    Write-Host '[SKIP] studio/node_modules missing; run npm --prefix studio ci to enable Studio checks.'
}
$node = if ($env:OS -eq 'Windows_NT') { 'node.exe' } else { 'node' }
& $node --test (Join-Path $repoRoot 'cloud/worker/test/worker.test.mjs')
$workerExit = $LASTEXITCODE
if ($workerExit -ne 0) { exit $workerExit }
# This final completion marker is descriptive evidence only, not a release or dispatch gate.
if (-not ($args -contains '--fast') -and -not ($args -contains '--preflight')) {
    if ($studioStatus -eq 'PASS') {
        Write-Host '[LOCAL-CI-COMPLETE] studio=PASS worker=PASS'
    } else {
        Write-Host '[LOCAL-CI-INCOMPLETE] studio=SKIP worker=PASS'
    }
}
exit $workerExit
