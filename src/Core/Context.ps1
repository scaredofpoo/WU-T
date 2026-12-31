# WU-T Runtime Context, Baseline Loader, Credential Sanitizer, and Redaction Engine

function Invoke-WUTSanitizeProxyUrl {
    param([AllowEmptyString()][string]$Value)

    if ([string]::IsNullOrEmpty($Value)) { return $Value }
    # Strip embedded user:pass@ from URLs (http://, https://, socks5://, etc.)
    $sanitized = [regex]::Replace($Value, '(?i)([a-z][a-z0-9+\-.]*://)([^/@\s:]+):([^/@\s]+)@', '$1<redacted>@')
    # Also handle single token user@host
    $sanitized = [regex]::Replace($sanitized, '(?i)([a-z][a-z0-9+\-.]*://)([^/@\s:]+)@', '$1<redacted>@')
    # Scrub inline proxy auth header values if ever present
    $sanitized = [regex]::Replace($sanitized, '(?i)(Proxy-Authorization|Authorization)\s*[:=]\s*[^\r\n;]+', '$1: <redacted>')
    return $sanitized
}

function Import-WUTBaselineConfig {
    param([string]$ConfigPath)

    if ([string]::IsNullOrEmpty($ConfigPath)) { return $null }
    if (-not (Test-Path -LiteralPath $ConfigPath -PathType Leaf)) {
        throw "Baseline config file not found: $ConfigPath"
    }

    $raw = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8
    $parsed = $raw | ConvertFrom-Json

    return [PSCustomObject]@{
        SourcePath                   = $ConfigPath
        ExpectedWinHttpProxy         = if ($parsed.PSObject.Properties['expectedWinHttpProxy']) { [string]$parsed.expectedWinHttpProxy } else { '' }
        ExpectedWinHttpBypass        = if ($parsed.PSObject.Properties['expectedWinHttpBypass'] -and $null -ne $parsed.expectedWinHttpBypass) { @($parsed.expectedWinHttpBypass) } else { @() }
        ExpectedUpdateMode           = if ($parsed.PSObject.Properties['expectedUpdateMode']) { [string]$parsed.expectedUpdateMode } else { '' }
        ExpectedWsusServer           = if ($parsed.PSObject.Properties['expectedWsusServer']) { [string]$parsed.expectedWsusServer } else { '' }
        ExpectedCorporateCA          = if ($parsed.PSObject.Properties['expectedCorporateCA']) { [string]$parsed.expectedCorporateCA } else { '' }
        ExpectedCorporateCAThumbprint = if ($parsed.PSObject.Properties['expectedCorporateCAThumbprint']) { [string]$parsed.expectedCorporateCAThumbprint } else { '' }
        ExtraEndpoints               = if ($parsed.PSObject.Properties['extraEndpoints'] -and $null -ne $parsed.extraEndpoints) { @($parsed.extraEndpoints) } else { @() }
        MaxDaysSinceLastUpdate       = if ($parsed.PSObject.Properties['maxDaysSinceLastUpdate'] -and $null -ne $parsed.maxDaysSinceLastUpdate) { [int]$parsed.maxDaysSinceLastUpdate } else { 90 }
    }
}

function New-WUTContext {
    param(
        [hashtable]$Options = @{},
        [hashtable]$Providers = $null
    )

    $isDefaultProviders = ($null -eq $Providers -and $null -eq $script:WUTCustomProviders)
    if ($null -eq $Providers) {
        $Providers = Get-WUTProviders
    }

    $nowUtc = (Get-Date).ToUniversalTime()
    $runId = $nowUtc.ToString('yyyyMMdd-HHmmss') + '-' + ([guid]::NewGuid().ToString('N').Substring(0, 6))
    $osInfo = & $Providers.GetOSInfo
    $isElevated = [bool](& $Providers.IsElevated)
    $langMode = [string](& $Providers.GetLanguageMode)

    $configPath = if ($Options.ContainsKey('ConfigPath')) { [string]$Options['ConfigPath'] } else { '' }
    $baseline = $null
    if (-not [string]::IsNullOrEmpty($configPath)) {
        $baseline = Import-WUTBaselineConfig -ConfigPath $configPath
    }

    $rawTestProxy = if ($Options.ContainsKey('TestProxy')) { [string]$Options['TestProxy'] } else { '' }
    $outputPath = if ($Options.ContainsKey('OutputPath') -and -not [string]::IsNullOrEmpty([string]$Options['OutputPath'])) {
        [string]$Options['OutputPath']
    } else {
        Join-Path (Get-Location).Path 'WU-T_Reports'
    }

    $ctx = [PSCustomObject]@{
        ToolName             = 'WU-T (Windows Update Troubleshooter)'
        ToolVersion          = '1.2.1'
        RunId                = $runId
        StartedAtUtc         = $nowUtc.ToString('yyyy-MM-ddTHH:mm:ssZ')
        CompletedAtUtc       = ''
        DurationSeconds      = 0
        Hostname             = if ($osInfo -and $osInfo.Hostname) { [string]$osInfo.Hostname } else { [string]$env:COMPUTERNAME }
        Domain               = if ($osInfo -and $osInfo.Domain) { [string]$osInfo.Domain } else { '' }
        IsElevated           = $isElevated
        LanguageMode         = $langMode
        OSInfo               = $osInfo
        Providers            = $Providers
        IsDefaultProviders   = $isDefaultProviders
        Baseline             = $baseline
        Options              = [PSCustomObject]@{
            Deep               = [bool]($Options['Deep'])
            OfflineSearch      = [bool]($Options['OfflineSearch'])
            Checks             = if ($Options.ContainsKey('Checks') -and $null -ne $Options['Checks'] -and @($Options['Checks']).Count -gt 0) { @($Options['Checks']) } else { @('All') }
            CompareWith        = if ($Options.ContainsKey('CompareWith')) { [string]$Options['CompareWith'] } else { '' }
            TestProxyRaw       = $rawTestProxy
            TestProxyDisplay   = Invoke-WUTSanitizeProxyUrl -Value $rawTestProxy
            TestDirect         = [bool]($Options['TestDirect'])
            TestAsSystem       = [bool]($Options['TestAsSystem'])
            Remediate          = [bool]($Options['Remediate'])
            WhatIfMode         = [bool]($Options['WhatIfMode'])
            AutoApproveLowRisk = [bool]($Options['AutoApproveLowRisk'])
            Force              = [bool]($Options['Force'])
            RemediationIds     = if ($Options.ContainsKey('RemediationIds') -and $null -ne $Options['RemediationIds']) { @($Options['RemediationIds']) } else { @() }
            Interactive        = [bool]($Options['Interactive'])
            ConsoleOnly        = [bool]($Options['ConsoleOnly'])
            Quiet              = [bool]($Options['Quiet'])
            NoParallel         = [bool]($Options['NoParallel'])
            ExportBundle       = [bool]($Options['ExportBundle'])
            Redact             = [bool]($Options['Redact'])
            ConfigPath         = $configPath
            OutputPath         = $outputPath
            TimeoutSeconds     = if ($Options.ContainsKey('TimeoutSeconds') -and $Options['TimeoutSeconds']) { [int]$Options['TimeoutSeconds'] } else { 15 }
            WuaTimeoutSeconds  = if ($Options.ContainsKey('WuaTimeoutSeconds') -and $Options['WuaTimeoutSeconds']) { [int]$Options['WuaTimeoutSeconds'] } else { 60 }
        }
        DetectedMode         = 'Unknown'
        ProxyState           = $null
        PolicyState          = $null
        SystemState          = $null
        ServicesState        = $null
        StorageState         = $null
        LogsState            = $null
        NetworkEscalation    = $null
        ComparisonReport     = $null
        ABSummary            = @()
        CachedHotFixes       = $null
        Checks               = New-Object System.Collections.Generic.List[object]
        EndpointResults      = New-Object System.Collections.Generic.List[object]
        RootCauses           = New-Object System.Collections.Generic.List[object]
        RemediationOutcomes  = New-Object System.Collections.Generic.List[object]
        Warnings             = New-Object System.Collections.Generic.List[string]
        RawArtifacts         = @{}
        RedactionMap         = @{}
        RedactionKeysSorted  = @()
        RedactionCounter     = 0
        OverallStatus        = 'Healthy'
        ExitCode             = 0
        ReportDirectory      = ''
        ReportFiles          = @{}
        _StartedTimer        = [System.Diagnostics.Stopwatch]::StartNew()
    }

    # Pre-seed redaction tokens for hostname/domain when Redact is enabled
    if ($ctx.Options.Redact) {
        if (-not [string]::IsNullOrEmpty($ctx.Hostname)) {
            $ctx.RedactionMap[$ctx.Hostname] = 'SERVER-REDACTED'
        }
        if (-not [string]::IsNullOrEmpty($ctx.Domain) -and $ctx.Domain -ne 'WORKGROUP') {
            $ctx.RedactionMap[$ctx.Domain] = 'corp.example.internal'
        }
        # Pre-seed local IP addresses
        try {
            $ips = & $Providers.GetSystemIPs
            $idx = 1
            foreach ($ip in $ips) {
                if (-not [string]::IsNullOrEmpty($ip) -and $ip -ne '127.0.0.1' -and $ip -ne '::1') {
                    if (-not $ctx.RedactionMap.ContainsKey($ip)) {
                        $ctx.RedactionMap[$ip] = "10.0.0.$idx"
                        $idx++
                    }
                }
            }
        } catch {
            # Non-fatal
        }
        $ctx.RedactionKeysSorted = @($ctx.RedactionMap.Keys | Sort-Object Length -Descending)
    }

    return $ctx
}

$script:WUTRedactRfc1918 = New-Object System.Text.RegularExpressions.Regex('\b(?:192\.168|172\.(?:1[6-9]|2\d|3[0-1]))\.\d{1,3}\.\d{1,3}\b', ([System.Text.RegularExpressions.RegexOptions]::Compiled))
$script:WUTRedact10Net = New-Object System.Text.RegularExpressions.Regex('\b10\.(?!0\.0\.\d{1,2}\b)\d{1,3}\.\d{1,3}\.\d{1,3}\b', ([System.Text.RegularExpressions.RegexOptions]::Compiled))
$script:WUTRedactInternalHost = New-Object System.Text.RegularExpressions.Regex('\b([a-z0-9][a-z0-9\-]*\.(?:local|internal|corp|lan|ad\.local|corp\.local))\b', ([System.Text.RegularExpressions.RegexOptions]::Compiled -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))
$script:WUTRedactDomainUser = New-Object System.Text.RegularExpressions.Regex('(?<![:\\A-Za-z0-9_\-\.])(?<!NT\s)(?!(?:NT AUTHORITY|NT SERVICE|BUILTIN|LocalMachine|CurrentUser|Windows|System32|Microsoft|ProgramData|Software|Policies|CBS|WinSxS|WindowsUpdate|Downloader|Network|DataStore|Auto Update)\\)([A-Z0-9_\-\.]+)\\([A-Z0-9_\-\.]+)(?![\\])', ([System.Text.RegularExpressions.RegexOptions]::Compiled -bor [System.Text.RegularExpressions.RegexOptions]::IgnoreCase))

function Invoke-WUTRedactText {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [AllowEmptyString()][string]$Text
    )

    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    # Always strip credentials even when -Redact is off
    $result = Invoke-WUTSanitizeProxyUrl -Value $Text

    if (-not $Context.Options.Redact) {
        return $result
    }

    # Apply explicit map (pre-sorted longest keys first so FQDN replaces before short hostname)
    $keys = if ($Context.RedactionKeysSorted -and $Context.RedactionKeysSorted.Count -gt 0) {
        $Context.RedactionKeysSorted
    } else {
        @($Context.RedactionMap.Keys | Sort-Object Length -Descending)
    }
    foreach ($k in $keys) {
        if (-not [string]::IsNullOrEmpty($k)) {
            $replacement = [string]$Context.RedactionMap[$k]
            $result = [regex]::Replace($result, [regex]::Escape($k), $replacement, [System.Text.RegularExpressions.RegexOptions]::IgnoreCase)
        }
    }

    # Mask RFC1918 IPv4 addresses generically (excluding already-substituted placeholders)
    $result = $script:WUTRedactRfc1918.Replace($result, '<private-ip>')
    # Mask 10.x.y.z only when not our placeholder 10.0.0.<small>
    $result = $script:WUTRedact10Net.Replace($result, '<private-ip>')

    # Mask corporate internal hostnames (e.g., .corp, .local, .internal, .lan)
    $result = $script:WUTRedactInternalHost.Replace($result, '<internal-host>')

    # Mask DOMAIN\user patterns (preserving Windows paths, registry hives, and built-in accounts)
    $result = $script:WUTRedactDomainUser.Replace($result, '<DOMAIN>\<user>')

    return $result
}

function Invoke-WUTRedactObject {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [AllowNull()][object]$InputObject
    )

    if ($null -eq $InputObject) { return $null }

    if ($InputObject -is [string]) {
        return (Invoke-WUTRedactText -Context $Context -Text $InputObject)
    }

    if ($InputObject -is [bool] -or $InputObject -is [int] -or $InputObject -is [int64] -or
        $InputObject -is [double] -or $InputObject -is [decimal] -or $InputObject -is [datetime]) {
        return $InputObject
    }

    if ($InputObject -is [System.Collections.IDictionary]) {
        $copy = [ordered]@{}
        foreach ($key in $InputObject.Keys) {
            $kStr = Invoke-WUTRedactText -Context $Context -Text ([string]$key)
            $copy[$kStr] = Invoke-WUTRedactObject -Context $Context -InputObject $InputObject[$key]
        }
        return $copy
    }

    if ($InputObject -is [System.Collections.IEnumerable]) {
        $list = New-Object System.Collections.Generic.List[object]
        foreach ($item in $InputObject) {
            $list.Add((Invoke-WUTRedactObject -Context $Context -InputObject $item))
        }
        return @($list.ToArray())
    }

    if ($InputObject -is [PSCustomObject]) {
        $out = [ordered]@{}
        foreach ($prop in $InputObject.PSObject.Properties) {
            $out[$prop.Name] = Invoke-WUTRedactObject -Context $Context -InputObject $prop.Value
        }
        return [PSCustomObject]$out
    }

    return (Invoke-WUTRedactText -Context $Context -Text ([string]$InputObject))
}

function Add-WUTCheckResult {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [Parameter(Mandatory = $true)][object]$Result
    )
    $Context.Checks.Add($Result)
}

function Add-WUTEndpointResult {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [Parameter(Mandatory = $true)][object]$Result
    )
    $Context.EndpointResults.Add($Result)
}

function Get-WUTHotFixesCached {
    param([Parameter(Mandatory = $true)][object]$Context)
    if ($null -eq $Context.CachedHotFixes) {
        $Context.CachedHotFixes = @(& $Context.Providers.GetHotFixes)
    }
    return @($Context.CachedHotFixes)
}
