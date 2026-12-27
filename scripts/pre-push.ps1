# Windows PowerShell 5.1 entry point for Git for Windows and manual checks.
$ErrorActionPreference = 'Stop'
& "$PSScriptRoot\local-ci.ps1" @args
exit $LASTEXITCODE
