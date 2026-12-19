[CmdletBinding()]
param(
    [string]$Manifest = (Join-Path $PSScriptRoot 'nvidia-geforce.json'),
    [uri]$Server = 'http://127.0.0.1:8787',
    [switch]$Apply
)

$ErrorActionPreference = 'Stop'
$today = [datetime]::UtcNow.Date
$reports = @(Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json -AsHashtable)
if ($reports.Count -eq 0) { throw 'The manifest is empty.' }

$ids = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$entries = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
foreach ($report in $reports) {
    if ($report.id -notmatch '^curated-[a-z0-9-]+$' -or !$ids.Add($report.id)) {
        throw "Missing, invalid, or duplicate advisory ID: $($report.id)"
    }
    if ([string]::IsNullOrWhiteSpace($report.provider) -or
        [string]::IsNullOrWhiteSpace($report.driver_version) -or
        [string]::IsNullOrWhiteSpace($report.summary) -or $report.summary.Length -gt 280 -or
        $report.resolved -isnot [bool] -or
        $report.source_kind -cnotin @('OfficialErrata', 'SecurityAdvisory', 'ForumReport') -or
        ($null -ne $report.os_family -and $report.os_family -cnotin @('Windows10', 'Windows11'))) {
        throw "Invalid vendor advisory fields: $($report.id)"
    }
    if ($report.source_kind -eq 'ForumReport' -and ($report.resolved -or $report.reproduced -or $report.is_positive_outcome -or
        $report.cisa_kev -or $null -ne $report.cvss_score -or !$report.hardware_model -or !$report.configuration)) {
        throw "Community reports require unverified issue status, model and configuration: $($report.id)"
    }
    $source = [uri]$report.source_url
    if (!$source.IsAbsoluteUri -or $source.Scheme -ne 'https' -or !$source.Host -or $source.UserInfo) {
        throw "Expected a vendor HTTPS source without credentials: $($report.id)"
    }
    $entry = @($report.provider, $report.driver_version.Trim(), $source.AbsoluteUri,
        ($report.summary.Trim() -replace '\s+', ' '), $report.hardware_vendor_id, $report.hardware_device_id,
        $report.subsys_id, $report.hardware_revision, $report.os_family, $report.os_build,
        $report.configuration, $report.multi_monitor, $report.resolved) -join "`n"
    if (!$entries.Add($entry)) { throw "Duplicate advisory content: $($report.id)" }
    $published = [datetime]::ParseExact($report.published_on, 'yyyy-MM-dd', [cultureinfo]::InvariantCulture)
    if ($published -gt $today) { throw "Publication date is in the future: $($report.id)" }
    $report.report_age_days = ($today - $published).Days
}

if ($Apply) {
    if (!$Server.IsAbsoluteUri -or $Server.UserInfo -or
        ($Server.Scheme -ne 'https' -and ($Server.Scheme -ne 'http' -or !$Server.IsLoopback))) {
        throw 'Use HTTPS or a local HTTP endpoint without credentials.'
    }
    $token = $env:DRIVERATLAS_REPORT_WRITE_TOKEN
    if ($token -cnotmatch '^[a-zA-Z0-9_-]{32,}$') {
        throw 'Set DRIVERATLAS_REPORT_WRITE_TOKEN to the curator credential.'
    }
    $endpoint = [uri]::new($Server, '/v1/reports')
    $headers = @{ Authorization = "Bearer $token" }
}

foreach ($report in $reports) {
    if ($Apply) {
        $receipt = Invoke-RestMethod -Uri $endpoint -Method Post -Headers $headers -ContentType 'application/json' `
            -Body ($report | ConvertTo-Json -Depth 10 -Compress) -MaximumRedirection 0 -TimeoutSec 15
        if ($receipt.status -ne 'accepted' -or $receipt.id -cne $report.id) {
            throw "Unexpected import receipt: $($report.id)"
        }
    }
    [pscustomobject]@{
        Status = if ($Apply) { 'Accepted' } else { 'Validated' }
        Id = $report.id
        Version = $report.driver_version
        Source = $report.source_url
    }
}
