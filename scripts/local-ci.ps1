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
exit $LASTEXITCODE
