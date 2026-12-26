# AI-OS v2.4 — Zero-Token Local CI Runner (Windows PowerShell 5.1)
# Run before committing or escalating any failure to a cloud model.
$ErrorActionPreference = "Stop"

$RepoRoot = Split-Path -Parent $PSScriptRoot
Set-Location $RepoRoot

function Invoke-Step {
    param(
        [string]$Label,
        [scriptblock]$Command
    )
    Write-Host "`n==> $Label" -ForegroundColor Cyan
    & $Command
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[FAIL] $Label (exit $LASTEXITCODE)" -ForegroundColor Red
        exit $LASTEXITCODE
    }
    Write-Host "[PASS] $Label" -ForegroundColor Green
}

Invoke-Step "cargo check --workspace" { cargo check --workspace }
Invoke-Step "cargo clippy --workspace --all-targets -- -D warnings" { cargo clippy --workspace --all-targets -- -D warnings }
Invoke-Step "cargo test --workspace" { cargo test --workspace }
Invoke-Step "ai-osd --demo-taint-audit" { cargo run -q -p ai-osd -- --demo-taint-audit }
Invoke-Step "python benchmark unit tests" { python -m unittest discover -s benchmarks -v }
Invoke-Step "python ai-forge unit tests" { python -m unittest discover -s tools/ai_forge/tests -v }
Invoke-Step "Stage 0 benchmark dry-run" { python benchmarks/bench_matrix.py --dry-run }

Write-Host "`nAll local zero-token CI checks passed." -ForegroundColor Green
