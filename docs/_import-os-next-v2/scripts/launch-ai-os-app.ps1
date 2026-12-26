# Launches AI-OS Studio on dedicated port 8795 with strict /api/studio-id identity check.
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
$Port = 8795
$Url = "http://127.0.0.1:$Port"

function Test-StudioUp {
    try {
        $resp = Invoke-RestMethod -UseBasicParsing -Uri "$Url/api/studio-id" -TimeoutSec 1
        return ($resp.service -eq "ai-os-studio")
    } catch {
        return $false
    }
}

function Open-AppWindow {
    $candidates = @(
        "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
        "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
        "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
        "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe"
    )
    foreach ($exe in $candidates) {
        if ($exe -and (Test-Path -LiteralPath $exe)) {
            Start-Process -FilePath $exe -ArgumentList @("--app=$Url", "--window-size=1280,820") | Out-Null
            return
        }
    }
    Start-Process $Url | Out-Null
}

if (Test-StudioUp) {
    Open-AppWindow
    exit 0
}

Set-Location $RepoRoot
$Python = (Get-Command python -ErrorAction Stop).Source
Start-Process -FilePath $Python -ArgumentList @("tools/ai-forge.py", "serve", "--port", "$Port") -WorkingDirectory $RepoRoot -WindowStyle Hidden | Out-Null

for ($i = 0; $i -lt 30; $i++) {
    Start-Sleep -Milliseconds 200
    if (Test-StudioUp) { break }
}

Open-AppWindow
