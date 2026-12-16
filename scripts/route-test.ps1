$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\release\easyproxy.exe'
if (-not (Test-Path -LiteralPath $bin)) {throw 'Build first with cargo build --release --locked'}
& (Join-Path $PSScriptRoot 'prepare.ps1')
$test = Start-Process -FilePath $bin -ArgumentList 'route-test' -Verb RunAs -WindowStyle Hidden -Wait -PassThru
$report = Join-Path $root "target\release\route-$($test.Id).txt"
Get-Content -LiteralPath $report -Encoding UTF8
Write-Output "Report: $report"
if ($test.ExitCode -ne 0) {throw 'Combined TCP and UDP verification failed'}
