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
if (Test-Path -LiteralPath (Join-Path (Split-Path -Parent $PSScriptRoot) 'studio\node_modules')) {
    & npm --prefix (Join-Path (Split-Path -Parent $PSScriptRoot) 'studio') run check
    exit $LASTEXITCODE
}
Write-Host '[SKIP] studio/node_modules missing; run npm --prefix studio ci to enable Studio checks.'
exit 0
