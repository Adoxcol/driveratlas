[CmdletBinding()]
param([switch]$SkipBuild)

$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Push-Location $root
try {
    if ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64') {
        throw 'This packaging command targets Windows x64.'
    }
    if (!$SkipBuild) {
        cargo build --locked --release -p driveratlas-desktop -p driveratlas-cli
        if ($LASTEXITCODE -ne 0) { throw 'Release build failed.' }
    }
    $metadata = cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json
    if ($LASTEXITCODE -ne 0) { throw 'Could not read the workspace version.' }
    $version = ($metadata.packages | Where-Object name -eq 'driveratlas-desktop').version
    $name = "DriverAtlas-$version-beta-windows-x64"
    $dist = Join-Path $root 'dist'
    $stage = Join-Path $dist $name
    New-Item -ItemType Directory -Path $stage -Force | Out-Null
    $files = @(
        @{ source = 'target/release/driveratlas-desktop.exe'; name = 'driveratlas-desktop.exe' },
        @{ source = 'target/release/driveratlas.exe'; name = 'driveratlas.exe' },
        @{ source = 'LICENSE'; name = 'LICENSE' },
        @{ source = 'BETA.md'; name = 'BETA.md' }
    )
    foreach ($file in $files) {
        Copy-Item -LiteralPath $file.source -Destination (Join-Path $stage $file.name) -Force
    }
    $hashes = foreach ($file in $files) {
        $hash = Get-FileHash -LiteralPath (Join-Path $stage $file.name) -Algorithm SHA256
        "$($hash.Hash.ToLowerInvariant())  $($file.name)"
    }
    $manifest = Join-Path $stage 'SHA256SUMS.txt'
    $hashes | Set-Content -LiteralPath $manifest -Encoding ascii
    $archive = Join-Path $dist "$name.zip"
    $archiveFiles = @($files | ForEach-Object { Join-Path $stage $_.name }) + $manifest
    Compress-Archive -LiteralPath $archiveFiles -DestinationPath $archive -Force
    $digest = Get-FileHash -LiteralPath $archive -Algorithm SHA256
    "$($digest.Hash.ToLowerInvariant())  $name.zip" | Set-Content -LiteralPath "$archive.sha256" -Encoding ascii
    Get-Item -LiteralPath $archive | Select-Object FullName, Length
    foreach ($exe in @('driveratlas-desktop.exe','driveratlas.exe')) {
        $signature = Get-AuthenticodeSignature -LiteralPath (Join-Path $stage $exe)
        Write-Output "$exe signature: $($signature.Status)"
    }
    Write-Output "Archive SHA-256: $($digest.Hash)"
} finally {
    Pop-Location
}
