# Keep stderr attached to the console and propagate the native process exit code.
$ErrorActionPreference = 'Stop'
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
$isFast = $args -contains '--fast'
$repoRoot = Split-Path -Parent $PSScriptRoot
$studio = Join-Path $repoRoot 'studio'
if ($isFast) {
    $changed = @(git -C $repoRoot --no-optional-locks diff --name-only HEAD 2>$null) + @(git -C $repoRoot --no-optional-locks ls-files --others --exclude-standard 2>$null)
    if (-not ($changed -match '^(studio/|cloud/worker/)')) {
        exit 0
    }
}
if (Test-Path -LiteralPath (Join-Path $studio 'node_modules')) {
    # Avoid npm.ps1 re-evaluating the caller's expressions in its own scope.
    $npm = if ($env:OS -eq 'Windows_NT') { 'npm.cmd' } else { 'npm' }
    & $npm --prefix $studio run check
    if ($LASTEXITCODE -ne 0) {
        exit $LASTEXITCODE
    }
} else {
    Write-Host '[SKIP] studio/node_modules missing; run npm --prefix studio ci to enable Studio checks.'
}
$node = if ($env:OS -eq 'Windows_NT') { 'node.exe' } else { 'node' }
& $node --test (Join-Path $repoRoot 'cloud/worker/test/worker.test.mjs')
exit $LASTEXITCODE
