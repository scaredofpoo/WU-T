# WU-T JSON Report, Network Team Escalation Brief (Markdown), and Support Bundle (.zip) Reporter

function New-WUTNetworkEscalationMarkdown {
    param([Parameter(Mandatory = $true)][object]$Context)

    if ($null -eq $Context.NetworkEscalation) { return '' }
    $ne = $Context.NetworkEscalation
    $esc = { param($t) return (Invoke-WUTRedactText -Context $Context -Text ([string]$t)) }

    $sb = New-Object System.Text.StringBuilder
    $null = $sb.AppendLine('# Network / Security Team Escalation Brief — Windows Update Connectivity')
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine("- **Server:** $(& $esc $ne.Hostname) ($(& $esc $ne.Domain))")
    $null = $sb.AppendLine("- **Generated (UTC):** $($ne.GeneratedAtUtc)")
    $null = $sb.AppendLine("- **Update Architecture Mode:** $($ne.UpdateMode)")
    $null = $sb.AppendLine("- **Configured WinHTTP Proxy:** $(if ($ne.WinHttpProxy) { & $esc $ne.WinHttpProxy } else { 'DIRECT' })")
    $null = $sb.AppendLine("- **Configured WinHTTP Bypass:** $(if ($ne.WinHttpBypass) { & $esc $ne.WinHttpBypass } else { '<none>' })")
    $null = $sb.AppendLine("- **Summary:** $(& $esc $ne.Summary)")
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('## Action Required')
    $null = $sb.AppendLine('')
    foreach ($f in $ne.Findings) {
        $null = $sb.AppendLine("### [$($f.Severity)] $($f.Id): $(& $esc $f.Title)")
        $null = $sb.AppendLine("- **Requested Action:** $(& $esc $f.ExternalTeamAction)")
        foreach ($e in $f.Evidence) {
            $null = $sb.AppendLine("- Evidence: $(& $esc $e)")
        }
        $null = $sb.AppendLine('')
    }

    if ($ne.BlockedEndpoints.Count -gt 0) {
        $null = $sb.AppendLine('## Observed Failing Endpoints')
        $null = $sb.AppendLine('')
        $null = $sb.AppendLine('| Endpoint | URL | Proxy Used | HTTP | TLS Issuer / Vendor | Error |')
        $null = $sb.AppendLine('| --- | --- | --- | --- | --- | --- |')
        foreach ($b in $ne.BlockedEndpoints) {
            $iss = if ($b.SslVendor) { "$($b.SslVendor) ($($b.TlsIssuer))" } else { $b.TlsIssuer }
            $null = $sb.AppendLine("| $(& $esc $b.Endpoint) | $(& $esc $b.Url) | $(& $esc $b.ProxyUsed) | $($b.HttpStatus) | $(& $esc $iss) | $(& $esc $b.Error) |")
        }
        $null = $sb.AppendLine('')
    }

    if (($ne.PSObject.Properties['ABComparisons'] -and $ne.ABComparisons.Count -gt 0) -or ($ne.PSObject.Properties['SystemDelta'] -and $ne.SystemDelta.Count -gt 0)) {
        $null = $sb.AppendLine('## Comparative Probe Evidence (A/B Proxy & SYSTEM Context)')
        $null = $sb.AppendLine('')
        if ($ne.PSObject.Properties['ABComparisons']) {
            foreach ($abLine in $ne.ABComparisons) {
                $null = $sb.AppendLine("- **A/B Test:** $(& $esc $abLine)")
            }
        }
        if ($ne.PSObject.Properties['SystemDelta']) {
            foreach ($sdLine in $ne.SystemDelta) {
                $null = $sb.AppendLine("- **SYSTEM Probe:** $(& $esc $sdLine)")
            }
        }
        $null = $sb.AppendLine('')
    }

    $null = $sb.AppendLine('## Required Windows Update Allow-List (No Proxy Auth / No SSL Inspection)')
    $null = $sb.AppendLine('')
    foreach ($u in $ne.RequiredAllowList) {
        $null = $sb.AppendLine("- ``$(& $esc $u)``")
    }
    $null = $sb.AppendLine('')
    $null = $sb.AppendLine('## Notes')
    $null = $sb.AppendLine('- Windows Update runs under `NT AUTHORITY\SYSTEM` and cannot answer interactive/user-based HTTP 407 proxy authentication challenges.')
    $null = $sb.AppendLine('- BITS requires HTTP/1.1 byte-range (`206 Partial Content`) responses from Microsoft CDN endpoints.')
    return $sb.ToString()
}

function ConvertTo-WUTReportPayload {
    param([Parameter(Mandatory = $true)][object]$Context)

    $raw = [PSCustomObject]@{
        ToolName            = $Context.ToolName
        ToolVersion         = $Context.ToolVersion
        RunId               = $Context.RunId
        StartedAtUtc        = $Context.StartedAtUtc
        CompletedAtUtc      = $Context.CompletedAtUtc
        DurationSeconds     = [math]::Round($Context.DurationSeconds, 2)
        Hostname            = $Context.Hostname
        Domain              = $Context.Domain
        IsElevated          = $Context.IsElevated
        LanguageMode        = $Context.LanguageMode
        DetectedMode        = $Context.DetectedMode
        OverallStatus       = $Context.OverallStatus
        ExitCode            = $Context.ExitCode
        Redacted            = $Context.Options.Redact
        OSInfo              = $Context.OSInfo
        Options             = [PSCustomObject]@{
            Deep              = $Context.Options.Deep
            OfflineSearch     = $Context.Options.OfflineSearch
            Checks            = $Context.Options.Checks
            CompareWith       = $Context.Options.CompareWith
            WuaTimeoutSeconds = $Context.Options.WuaTimeoutSeconds
            TestProxy         = $Context.Options.TestProxyDisplay
            TestDirect        = $Context.Options.TestDirect
            TestAsSystem      = $Context.Options.TestAsSystem
            Remediate         = $Context.Options.Remediate
            WhatIfMode        = $Context.Options.WhatIfMode
            ConfigPath        = $Context.Options.ConfigPath
        }
        SystemState         = $Context.SystemState
        PolicyState         = $Context.PolicyState
        ProxyState          = $Context.ProxyState
        ServicesState       = $Context.ServicesState
        StorageState        = $Context.StorageState
        LogsState           = $Context.LogsState
        RootCauses          = @($Context.RootCauses.ToArray())
        Checks              = @($Context.Checks.ToArray())
        EndpointResults     = @($Context.EndpointResults.ToArray())
        RemediationOutcomes = @($Context.RemediationOutcomes.ToArray())
        NetworkEscalation   = $Context.NetworkEscalation
        ComparisonReport    = $Context.ComparisonReport
        Warnings            = @($Context.Warnings.ToArray())
    }

    return (Invoke-WUTRedactObject -Context $Context -InputObject $raw)
}

function Write-WUTJsonReport {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    $payload = ConvertTo-WUTReportPayload -Context $Context
    $json = $payload | ConvertTo-Json -Depth 10
    Set-Content -LiteralPath $FilePath -Value $json -Encoding UTF8
    return $FilePath
}

function Export-WUTSupportBundle {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [Parameter(Mandatory = $true)][string]$ReportDir
    )

    $safeHost = (Invoke-WUTRedactText -Context $Context -Text $Context.Hostname) -replace '[^a-zA-Z0-9_\-]', '_'
    $zipPath = Join-Path (Split-Path $ReportDir -Parent) ("WU-T_Bundle_${safeHost}_$($Context.RunId).zip")
    $stagingDir = Join-Path $ReportDir 'bundle_staging'
    if (Test-Path -LiteralPath $stagingDir) {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force
    }
    $null = New-Item -ItemType Directory -Path $stagingDir -Force

    try {
        # Copy generated reports
        foreach ($key in $Context.ReportFiles.Keys) {
            $fp = $Context.ReportFiles[$key]
            if ($fp -and (Test-Path -LiteralPath $fp -PathType Leaf)) {
                Copy-Item -LiteralPath $fp -Destination $stagingDir -Force
            }
        }
        # Dump sanitized raw diagnostic artifacts
        $rawDir = Join-Path $stagingDir 'raw'
        $null = New-Item -ItemType Directory -Path $rawDir -Force
        foreach ($name in $Context.RawArtifacts.Keys) {
            $val = $Context.RawArtifacts[$name]
            $outPath = Join-Path $rawDir $name
            if ($val -is [string]) {
                $clean = Invoke-WUTRedactText -Context $Context -Text $val
                Set-Content -LiteralPath $outPath -Value $clean -Encoding UTF8
            } else {
                $cleanObj = Invoke-WUTRedactObject -Context $Context -InputObject $val
                ($cleanObj | ConvertTo-Json -Depth 8) | Set-Content -LiteralPath $outPath -Encoding UTF8
            }
        }

        if (Test-Path -LiteralPath $zipPath) { Remove-Item -LiteralPath $zipPath -Force }
        try {
            $zipType = ('System.IO.Compression.ZipFile' -as [type])
            if ($null -eq $zipType) {
                $null = [System.Reflection.Assembly]::Load('System.IO.Compression.FileSystem')
                $zipType = ('System.IO.Compression.ZipFile' -as [type])
            }
            if ($null -ne $zipType) {
                [System.IO.Compression.ZipFile]::CreateFromDirectory($stagingDir, $zipPath)
            } else {
                Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $zipPath -Force
            }
        } catch {
            # Fallback to Compress-Archive (PS 5.1 / 7+)
            Compress-Archive -Path (Join-Path $stagingDir '*') -DestinationPath $zipPath -Force
        }
        return $zipPath
    } finally {
        Remove-Item -LiteralPath $stagingDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}
