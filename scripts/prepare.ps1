# Run without elevation from a Windows x64 PowerShell session.
$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$vendor = Join-Path $root 'target\vendor'
$version = 'WinDivert-2.2.2-A'
$zip = Join-Path $vendor "$version.zip"
$lib = Join-Path $vendor "$version\x64"
New-Item -ItemType Directory -Force -Path $vendor | Out-Null
if (-not (Test-Path -LiteralPath $zip)) {
    Invoke-WebRequest -Uri "https://www.reqrypt.org/download/$version.zip" -OutFile $zip
}
if ((Get-FileHash -LiteralPath $zip -Algorithm SHA256).Hash -ne '63CB41763BB4B20F600B6DE04E991A9C2BE73279E317D4D82F237B150C5F3F15') {
    throw 'Unexpected WinDivert archive SHA-256'
}
$checks = @{
    'WinDivert.dll' = 'C1E060EE19444A259B2162F8AF0F3FE8C4428A1C6F694DCE20DE194AC8D7D9A2'
    'WinDivert64.sys' = '8DA085332782708D8767BCACE5327A6EC7283C17CFB85E40B03CD2323A90DDC2'
}
foreach ($item in @('LICENSE', 'x64/WinDivert.dll', 'x64/WinDivert64.sys')) {
    if (-not (Test-Path -LiteralPath (Join-Path $vendor "$version/$item"))) {
        tar.exe -xf $zip -C $vendor "$version/$item"
        if ($LASTEXITCODE -ne 0) { throw "Cannot extract $item" }
    }
}
foreach ($name in $checks.Keys) {
    if ((Get-FileHash -LiteralPath (Join-Path $lib $name) -Algorithm SHA256).Hash -ne $checks[$name]) {
        throw "Unexpected SHA-256 for $name"
    }
}
if ((Get-AuthenticodeSignature -FilePath (Join-Path $lib 'WinDivert64.sys')).Status -ne 'Valid') {
    throw 'WinDivert64.sys signature validation failed'
}
Write-Output 'WinDivert 2.2.2-A x64 verified. No driver started.'
