# Run from a non-elevated shell. The test only captures its own synthetic destination.
$ErrorActionPreference = 'Stop'
Push-Location (Split-Path -Parent $PSScriptRoot)
try {
    & (Join-Path $PSScriptRoot 'prepare.ps1')
    cargo build --release --locked --example load-client
    if ($LASTEXITCODE -ne 0) { throw 'Load client build failed' }
    $artifacts = cargo test --release --locked --lib --no-run --message-format json | ForEach-Object { ConvertFrom-Json $_ }
    if ($LASTEXITCODE -ne 0) { throw 'Relay test build failed' }
    $binary = ($artifacts | Where-Object { $_.executable -and $_.target.name -eq 'easyproxy' }).executable
    if (!$binary) { throw 'Relay test executable missing' }
    $test = Start-Process -FilePath $binary -ArgumentList '--ignored --exact divert::load::relay' -Verb RunAs -WindowStyle Hidden -PassThru
    $report = Join-Path (Split-Path -Parent $binary) "load-$($test.Id).txt"
    Write-Output "Report: $report"
    if (!$test.WaitForExit(150000)) { throw 'Load test timed out' }
    Get-Content -LiteralPath $report
    if ($test.ExitCode -ne 0) { throw 'Load test failed' }
} finally {
    Pop-Location
}
