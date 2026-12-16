param(
    [ValidateRange(2, 1000)] [int]$Rounds = 500,
    [switch]$External
)
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$bin = Join-Path $root 'target\release\easyproxy.exe'
if (-not (Test-Path -LiteralPath $bin)) { throw 'Build first with cargo build --release --locked' }
& (Join-Path $PSScriptRoot 'prepare.ps1')
$arguments = if ($External) { 'owners-external' } else { 'owners', $Rounds.ToString() }
$test = Start-Process -FilePath $bin -ArgumentList $arguments -Verb RunAs -WindowStyle Hidden -Wait -PassThru
$report = Join-Path $root "target\release\owners-$($test.Id).txt"
Get-Content -LiteralPath $report -Encoding UTF8
if ($test.ExitCode -ne 0) { throw "Owner test failed. See $report" }
