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
$studio = Join-Path (Split-Path -Parent $PSScriptRoot) 'studio'
if (Test-Path -LiteralPath (Join-Path $studio 'node_modules')) {
    # Avoid npm.ps1 re-evaluating the caller's expressions in its own scope.
    $npm = if ($env:OS -eq 'Windows_NT') { 'npm.cmd' } else { 'npm' }
    & $npm --prefix $studio run check
    exit $LASTEXITCODE
}
Write-Host '[SKIP] studio/node_modules missing; run npm --prefix studio ci to enable Studio checks.'
exit 0
