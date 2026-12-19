[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$Archive,
    [Parameter(Mandatory)][version]$Version,
    [Parameter(Mandatory)][uri]$ArtifactUrl,
    [Parameter(Mandatory)][string]$SigningThumbprint,
    [Parameter(Mandatory)][uri]$TimestampServer,
    [Parameter(Mandatory)][string]$Output
)

$ErrorActionPreference = 'Stop'
if ($ArtifactUrl.Scheme -ne 'https' -or $ArtifactUrl.UserInfo -or
    $TimestampServer.Scheme -ne 'https' -or $TimestampServer.UserInfo) { throw 'Use HTTPS endpoints without embedded credentials.' }
$certificate = Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert |
    Where-Object Thumbprint -eq $SigningThumbprint | Select-Object -First 1
if (!$certificate -or !$certificate.HasPrivateKey) { throw 'Code-signing certificate with private key was not found.' }
if ([IO.Path]::GetExtension($Output) -ne '.psd1') { throw 'Manifest must be a PowerShell data file (.psd1).' }
$hash = (Get-FileHash -LiteralPath $Archive -Algorithm SHA256).Hash
$escapedUrl = $ArtifactUrl.AbsoluteUri.Replace("'", "''")
$data = @"
@{
    Format = 1
    Product = 'DriverAtlas'
    Version = '$Version'
    ArchiveUrl = '$escapedUrl'
    SHA256 = '$hash'
}
"@
Set-Content -LiteralPath $Output -Value $data -Encoding utf8BOM
$signature = Set-AuthenticodeSignature -FilePath $Output -Certificate $certificate -HashAlgorithm SHA256 -TimestampServer $TimestampServer.AbsoluteUri
if ($signature.Status -ne 'Valid' -or $signature.SignerCertificate.Thumbprint -ne $certificate.Thumbprint) {
    throw 'Update manifest signature verification failed.'
}
$signature | Select-Object Status, Path
