[CmdletBinding()]
param(
    [Parameter(Mandatory)][uri]$ManifestUrl,
    [Parameter(Mandatory)][string]$InstalledCli,
    [Parameter(Mandatory)][version]$InstalledVersion,
    [switch]$Stage
)

$ErrorActionPreference = 'Stop'

function Assert-TrustedSignature([string]$Path, [string]$ExpectedThumbprint) {
    $signature = Get-AuthenticodeSignature -LiteralPath $Path
    if ($signature.Status -ne 'Valid' -or !$signature.SignerCertificate -or
        $signature.SignerCertificate.Thumbprint -ne $ExpectedThumbprint) {
        throw "Untrusted signature: $Path"
    }
}

if ($ManifestUrl.Scheme -ne 'https' -or $ManifestUrl.UserInfo) { throw 'Manifest must use HTTPS without credentials.' }
$installed = Get-AuthenticodeSignature -LiteralPath $InstalledCli
if ($installed.Status -ne 'Valid' -or !$installed.SignerCertificate) {
    throw 'A valid signed DriverAtlas installation is required for trusted automatic update checks.'
}
$thumbprint = $installed.SignerCertificate.Thumbprint
$work = Join-Path $env:TEMP ('driveratlas-update-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$manifestFile = Join-Path $work 'update.psd1'
Invoke-WebRequest -Uri $ManifestUrl -MaximumRedirection 0 -TimeoutSec 30 -OutFile $manifestFile
Assert-TrustedSignature $manifestFile $thumbprint
$manifest = Import-PowerShellDataFile -LiteralPath $manifestFile
if ($manifest.Format -ne 1 -or $manifest.Product -ne 'DriverAtlas' -or $manifest.SHA256 -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'Invalid update manifest.'
}
$url = [uri]$manifest.ArchiveUrl
if ($url.Scheme -ne 'https' -or $url.UserInfo) { throw 'Invalid update archive URL.' }
if ([version]$manifest.Version -le $InstalledVersion) { Write-Output 'Installed version is current.'; return }
Write-Output "Verified update available: $($manifest.Version)"
if (!$Stage) { return }

$archive = Join-Path $work 'update.zip'
Invoke-WebRequest -Uri $url -MaximumRedirection 0 -TimeoutSec 120 -OutFile $archive
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash -ne $manifest.SHA256) { throw 'Update archive SHA-256 mismatch.' }
$allowedFiles = @('driveratlas.exe', 'driveratlas-desktop.exe', 'BETA.md', 'LICENSE', 'SHA256SUMS.txt', 'check-update.ps1')
$zip = [IO.Compression.ZipFile]::OpenRead($archive)
try {
    $names = @($zip.Entries | ForEach-Object FullName)
    if ($names.Count -ne $allowedFiles.Count -or @($names | Select-Object -Unique).Count -ne $names.Count -or
        @($names | Where-Object { $_ -cnotin $allowedFiles }).Count -gt 0) { throw 'Unexpected update archive structure.' }
} finally { $zip.Dispose() }
$destination = Join-Path $work 'staged'
Expand-Archive -LiteralPath $archive -DestinationPath $destination
foreach ($file in @('driveratlas.exe', 'driveratlas-desktop.exe', 'check-update.ps1')) {
    Assert-TrustedSignature (Join-Path $destination $file) $thumbprint
}
Write-Output "Verified signed update staged at $destination"
