# AI-OS v2.4 - Windows Pre-Push Validation Script
# Runs before git push to catch errors locally instead of waiting for GitHub CI.
# Compatible with Windows PowerShell (no bash/wsl required).
#
# Usage:
#   ./scripts/pre-push.ps1
#
# Exits non-zero on any validation failure.

$ErrorActionPreference = "Stop"
$REPO_ROOT = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$FAILURES = 0

Write-Host "==> AI-OS Pre-Push Validation (Windows)" -ForegroundColor Cyan
Write-Host "    Repo root: $REPO_ROOT" -ForegroundColor Gray
Write-Host ""

# --- 1. Verify os/Containerfile exists ---------------------------------------
$CONTAINERFILE = Join-Path $REPO_ROOT "os/Containerfile"
if (-not (Test-Path $CONTAINERFILE)) {
    Write-Host "FAIL: os/Containerfile not found" -ForegroundColor Red
    exit 2
}
Write-Host "[PASS] os/Containerfile exists" -ForegroundColor Green

# --- 2. Check for CRLF line endings ------------------------------------------
$CRLF_LINES = Select-String -Path $CONTAINERFILE -Pattern "`r`n" -SimpleMatch
if ($CRLF_LINES) {
    Write-Host "FAIL: os/Containerfile contains CRLF line endings; convert to LF" -ForegroundColor Red
    $CRLF_LINES | ForEach-Object { Write-Host "    Line $($_.LineNumber): $($_.Line)" -ForegroundColor Gray }
    $FAILURES++
} else {
    Write-Host "[PASS] os/Containerfile uses Unix LF line endings" -ForegroundColor Green
}

# --- 3. Audit all COPY source paths -------------------------------------------
Write-Host ""
Write-Host "==> Auditing COPY source paths in os/Containerfile" -ForegroundColor Cyan

$COPY_LINES = Select-String -Path $CONTAINERFILE -Pattern "^COPY" -SimpleMatch
$MISSING_COPIES = 0
$GLOB_COPIES = 0
$FROM_COPIES = 0
$ABSOLUTE_COPIES = 0

foreach ($line in $COPY_LINES) {
    $raw = $line.Line.ToString()

    # Skip comments
    if ($raw.TrimStart().StartsWith("#")) { continue }

    # Extract arguments after "COPY" keyword
    $rest = $raw -replace "^COPY\s+", ""

    # Skip flags (--from, --chown, etc.)
    while ($rest -match "^--") {
        $rest = $rest -replace "^--\S+", ""
        $rest = $rest.TrimStart()
        # Skip flag value if separate token
        if ($rest -match "^\S+$") { $rest = "" ; break }
        if ($rest -match "^\s+") { $rest = $rest -replace "^\s+", "" }
    }

    # Trim leading whitespace
    $rest = $rest.TrimStart()

    # Split into tokens
    $tokens = $rest -split "\s+"

    if ($tokens.Count -lt 2) { continue }

    # All but last token are sources
    for ($i = 0; $i -lt ($tokens.Count - 1); $i++) {
        $src = $tokens[$i]

        # Skip build context root '.'
        if ($src -eq ".") { continue }

        # Skip absolute build-stage paths (e.g. /usr/bin/...)
        if ($src.StartsWith("/")) {
            $ABSOLUTE_COPIES++
            continue
        }

        # Skip glob patterns (e.g. *.slice, *.timer, *.service)
        if ($src -match "[\*\?\[\]]") {
            $GLOB_COPIES++
            continue
        }

        # Skip --from= build stage references
        if ($src -match "^--from=") {
            $FROM_COPIES++
            continue
        }

        # Check if source exists in workspace
        $fullPath = Join-Path $REPO_ROOT $src
        if (-not (Test-Path $fullPath)) {
            Write-Host "FAIL: COPY source not found: $src" -ForegroundColor Red
            $MISSING_COPIES++
        }
    }
}

if ($MISSING_COPIES -eq 0) {
    Write-Host "[PASS] All COPY source paths exist" -ForegroundColor Green
} else {
    Write-Host "FAIL: $MISSING_COPIES COPY source path(s) missing" -ForegroundColor Red
    $FAILURES++
}

if ($GLOB_COPIES -gt 0) {
    Write-Host "[INFO] $GLOB_COPIES glob-pattern COPY source(s) skipped (expected, e.g. *.slice)" -ForegroundColor Yellow
}
if ($ABSOLUTE_COPIES -gt 0) {
    Write-Host "[INFO] $ABSOLUTE_COPIES absolute-path COPY source(s) skipped (expected, e.g. /usr/bin/...)" -ForegroundColor Yellow
}

# --- 4. Check for common shell script bugs ------------------------------------
Write-Host ""
Write-Host "==> Checking scripts/pre-build.sh for common bugs" -ForegroundColor Cyan

$PRE_BUILD = Join-Path $REPO_ROOT "scripts/pre-build.sh"

# Check for undefined variable 'm' bug
$UNDEFINED_M = Select-String -Path $PRE_BUILD -Pattern "print\(m\." -SimpleMatch
if ($UNDEFINED_M) {
    Write-Host "FAIL: scripts/pre-build.sh contains undefined variable 'm' (should be 'pm')" -ForegroundColor Red
    $FAILURES++
} else {
    Write-Host "[PASS] No undefined 'm' variable in pre-build.sh" -ForegroundColor Green
}

# Check for glob-skip logic
$HAS_GLOB_SKIP = Select-String -Path $PRE_BUILD -Pattern "Skip glob patterns" -SimpleMatch
if ($HAS_GLOB_SKIP) {
    Write-Host "[PASS] pre-build.sh has glob-pattern skip logic" -ForegroundColor Green
} else {
    Write-Host "WARN: pre-build.sh missing glob-pattern skip logic" -ForegroundColor Yellow
}

# Check for absolute-path skip logic
$HAS_ABS_SKIP = Select-String -Path $PRE_BUILD -Pattern "Skip absolute build-stage paths" -SimpleMatch
if ($HAS_ABS_SKIP) {
    Write-Host "[PASS] pre-build.sh has absolute-path skip logic" -ForegroundColor Green
} else {
    Write-Host "WARN: pre-build.sh missing absolute-path skip logic" -ForegroundColor Yellow
}

# --- 5. Run cargo check (if Rust available) -----------------------------------
if (Get-Command cargo -ErrorAction SilentlyContinue) {
    Write-Host ""
    Write-Host "==> Running cargo check --workspace --locked" -ForegroundColor Cyan
    $cargoProcess = Start-Process -FilePath "cargo" -ArgumentList "check --workspace --locked" -NoNewWindow -Wait -PassThru -RedirectStandardOutput "cargo_check.out" -RedirectStandardError "cargo_check.err"
    if ($cargoProcess.ExitCode -eq 0) {
        Write-Host "[PASS] cargo check --workspace --locked" -ForegroundColor Green
    } else {
        Write-Host "FAIL: cargo check --workspace --locked failed" -ForegroundColor Red
        if (Test-Path "cargo_check.err") { Get-Content "cargo_check.err" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        if (Test-Path "cargo_check.out") { Get-Content "cargo_check.out" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        $FAILURES++
    }
    if (Test-Path "cargo_check.out") { Remove-Item "cargo_check.out" }
    if (Test-Path "cargo_check.err") { Remove-Item "cargo_check.err" }

    # --- 6. Run cargo clippy ----------------------------------------------------
    Write-Host ""
    Write-Host "==> Running cargo clippy --workspace --all-targets -- -D warnings" -ForegroundColor Cyan
    $cargoProcess = Start-Process -FilePath "cargo" -ArgumentList "clippy --workspace --all-targets -- -D warnings" -NoNewWindow -Wait -PassThru -RedirectStandardOutput "cargo_clippy.out" -RedirectStandardError "cargo_clippy.err"
    if ($cargoProcess.ExitCode -eq 0) {
        Write-Host "[PASS] cargo clippy passed" -ForegroundColor Green
    } else {
        Write-Host "FAIL: cargo clippy failed" -ForegroundColor Red
        if (Test-Path "cargo_clippy.err") { Get-Content "cargo_clippy.err" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        if (Test-Path "cargo_clippy.out") { Get-Content "cargo_clippy.out" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        $FAILURES++
    }
    if (Test-Path "cargo_clippy.out") { Remove-Item "cargo_clippy.out" }
    if (Test-Path "cargo_clippy.err") { Remove-Item "cargo_clippy.err" }

    # --- 7. Run cargo test ------------------------------------------------------
    Write-Host ""
    Write-Host "==> Running cargo test --workspace --locked" -ForegroundColor Cyan
    $cargoProcess = Start-Process -FilePath "cargo" -ArgumentList "test --workspace --locked" -NoNewWindow -Wait -PassThru -RedirectStandardOutput "cargo_test.out" -RedirectStandardError "cargo_test.err"
    if ($cargoProcess.ExitCode -eq 0) {
        Write-Host "[PASS] cargo test --workspace --locked" -ForegroundColor Green
    } else {
        Write-Host "FAIL: cargo test --workspace --locked failed" -ForegroundColor Red
        if (Test-Path "cargo_test.err") { Get-Content "cargo_test.err" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        if (Test-Path "cargo_test.out") { Get-Content "cargo_test.out" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        $FAILURES++
    }
    if (Test-Path "cargo_test.out") { Remove-Item "cargo_test.out" }
    if (Test-Path "cargo_test.err") { Remove-Item "cargo_test.err" }
} else {
    Write-Host ""
    Write-Host "[SKIP] cargo not found - skipping Rust checks" -ForegroundColor Yellow
}

# --- 8. Run Python tests (if Python available) --------------------------------
if (Get-Command python -ErrorAction SilentlyContinue) {
    Write-Host ""
    Write-Host "==> Running Python benchmark unit tests" -ForegroundColor Cyan
    $pyProcess = Start-Process -FilePath "python" -ArgumentList "-m unittest discover -s benchmarks -v" -NoNewWindow -Wait -PassThru -RedirectStandardOutput "py_bench.out" -RedirectStandardError "py_bench.err"
    if ($pyProcess.ExitCode -eq 0) {
        Write-Host "[PASS] Python benchmark unit tests" -ForegroundColor Green
    } else {
        Write-Host "FAIL: Python benchmark unit tests failed" -ForegroundColor Red
        if (Test-Path "py_bench.err") { Get-Content "py_bench.err" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        if (Test-Path "py_bench.out") { Get-Content "py_bench.out" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        $FAILURES++
    }
    if (Test-Path "py_bench.out") { Remove-Item "py_bench.out" }
    if (Test-Path "py_bench.err") { Remove-Item "py_bench.err" }

    Write-Host ""
    Write-Host "==> Running Python ai-forge unit tests" -ForegroundColor Cyan
    $pyProcess = Start-Process -FilePath "python" -ArgumentList "-m unittest discover -s tools/ai_forge/tests -v" -NoNewWindow -Wait -PassThru -RedirectStandardOutput "py_forge.out" -RedirectStandardError "py_forge.err"
    if ($pyProcess.ExitCode -eq 0) {
        Write-Host "[PASS] Python ai-forge unit tests" -ForegroundColor Green
    } else {
        Write-Host "FAIL: Python ai-forge unit tests failed" -ForegroundColor Red
        if (Test-Path "py_forge.err") { Get-Content "py_forge.err" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        if (Test-Path "py_forge.out") { Get-Content "py_forge.out" | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray } }
        $FAILURES++
    }
    if (Test-Path "py_forge.out") { Remove-Item "py_forge.out" }
    if (Test-Path "py_forge.err") { Remove-Item "py_forge.err" }
} else {
    Write-Host ""
    Write-Host "[SKIP] python not found - skipping Python tests" -ForegroundColor Yellow
}

# --- 9. Bash syntax check (if Git Bash / WSL available) -----------------------
if (Get-Command bash -ErrorAction SilentlyContinue) {
    Write-Host ""
    Write-Host "==> Running bash -n syntax check on shell scripts" -ForegroundColor Cyan
    $bashCheck = bash -c "bash -n scripts/*.sh os/scripts/*.sh" 2>&1
    if ($LASTEXITCODE -eq 0) {
        Write-Host "[PASS] Shell scripts pass syntax check" -ForegroundColor Green
    } else {
        Write-Host "FAIL: Shell script syntax check failed" -ForegroundColor Red
        $bashCheck | ForEach-Object { Write-Host "    $_" -ForegroundColor Gray }
        $FAILURES++
    }
} else {
    Write-Host ""
    Write-Host "[SKIP] bash not found - skipping shell syntax check" -ForegroundColor Yellow
}

# --- Summary ------------------------------------------------------------------
Write-Host ""
Write-Host "========================================" -ForegroundColor Cyan
if ($FAILURES -eq 0) {
    Write-Host "All pre-push checks passed." -ForegroundColor Green
    exit 0
} else {
    Write-Host "$FAILURES check(s) failed. Fix before pushing." -ForegroundColor Red
    exit 1
}