# WU-T Diagnostic Module 03: Multi-Layer Proxy & Network Stack Diagnostics

function Get-WUTPacDirectives {
    param([string]$PacContent)

    $proxies = @()
    $hasDirect = $false
    if ([string]::IsNullOrEmpty($PacContent)) {
        return [PSCustomObject]@{ Proxies = @(); HasDirect = $false }
    }
    $matches = [regex]::Matches($PacContent, '(?i)(PROXY|HTTPS|SOCKS5?)\s+([a-z0-9\.\-]+:\d+)')
    $seen = @{}
    foreach ($m in $matches) {
        $entry = $m.Groups[2].Value.ToLowerInvariant()
        if (-not $seen.ContainsKey($entry)) {
            $seen[$entry] = $true
            $proxies += $entry
        }
    }
    if ($PacContent -match '(?i)\bDIRECT\b') { $hasDirect = $true }
    return [PSCustomObject]@{ Proxies = $proxies; HasDirect = $hasDirect }
}

function Normalize-WUTProxyString {
    param([string]$Raw)
    if ([string]::IsNullOrEmpty($Raw)) { return '' }
    $s = Invoke-WUTSanitizeProxyUrl -Value $Raw.Trim()
    $s = $s -replace '^https?://', ''
    return $s.TrimEnd('/').ToLowerInvariant()
}

function Invoke-WUTDiagProxyAndNetwork {
    param([Parameter(Mandatory = $true)][object]$Context)

    $p = $Context.Providers

    # 1. WinHTTP Proxy (netsh + binary WinHttpSettings)
    $wh = & $p.GetWinHttpProxy
    $winHttpAccess = 'DIRECT'
    $winHttpProxy = ''
    $winHttpBypass = ''
    $winHttpAutoConfig = ''
    $winHttpAutoDetect = $false
    $winHttpRaw = ''
    if ($null -ne $wh) {
        $winHttpAccess = [string]$wh.AccessType
        $winHttpProxy = Invoke-WUTSanitizeProxyUrl -Value ([string]$wh.ProxyServer)
        $winHttpBypass = [string]$wh.BypassList
        $winHttpAutoConfig = Invoke-WUTSanitizeProxyUrl -Value ([string]$wh.AutoConfig)
        $winHttpAutoDetect = [bool]$wh.AutoDetect
        $winHttpRaw = Invoke-WUTSanitizeProxyUrl -Value ([string]$wh.NetshOutput)
    }

    # 2. WinINET Current User
    $cuReg = & $p.GetRegistryValues 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    if ($null -eq $cuReg) { $cuReg = @{} }
    $cuProxyEnable = if ($cuReg.ContainsKey('ProxyEnable')) { [int]$cuReg['ProxyEnable'] } else { 0 }
    $cuProxyServer = if ($cuReg.ContainsKey('ProxyServer')) { Invoke-WUTSanitizeProxyUrl -Value ([string]$cuReg['ProxyServer']) } else { '' }
    $cuProxyOverride = if ($cuReg.ContainsKey('ProxyOverride')) { [string]$cuReg['ProxyOverride'] } else { '' }
    $cuAutoConfigUrl = if ($cuReg.ContainsKey('AutoConfigURL')) { Invoke-WUTSanitizeProxyUrl -Value ([string]$cuReg['AutoConfigURL']) } else { '' }
    $cuAutoDetect = if ($cuReg.ContainsKey('AutoDetect')) { [int]$cuReg['AutoDetect'] } else { 0 }

    # 3. WinINET NT AUTHORITY\SYSTEM (HKU\.DEFAULT) - Admin only
    $sysProxyAvailable = $false
    $sysProxyEnable = 0
    $sysProxyServer = ''
    $sysAutoConfigUrl = ''
    $sysAutoDetect = 0
    if ($Context.IsElevated) {
        $sysReg = & $p.GetRegistryValues 'Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Internet Settings'
        if ($null -ne $sysReg) {
            $sysProxyAvailable = $true
            $sysProxyEnable = if ($sysReg.ContainsKey('ProxyEnable')) { [int]$sysReg['ProxyEnable'] } else { 0 }
            $sysProxyServer = if ($sysReg.ContainsKey('ProxyServer')) { Invoke-WUTSanitizeProxyUrl -Value ([string]$sysReg['ProxyServer']) } else { '' }
            $sysAutoConfigUrl = if ($sysReg.ContainsKey('AutoConfigURL')) { Invoke-WUTSanitizeProxyUrl -Value ([string]$sysReg['AutoConfigURL']) } else { '' }
            $sysAutoDetect = if ($sysReg.ContainsKey('AutoDetect')) { [int]$sysReg['AutoDetect'] } else { 0 }
        }
    }

    # 4. ProxySettingsPerUser machine policy
    $inetPol = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\Internet Settings'
    $proxySettingsPerUser = if ($inetPol -and $inetPol.ContainsKey('ProxySettingsPerUser')) { [int]$inetPol['ProxySettingsPerUser'] } else { -1 }

    # 5. Environment variables (sanitized)
    $envHttp = Invoke-WUTSanitizeProxyUrl -Value ([string]$env:HTTP_PROXY)
    $envHttps = Invoke-WUTSanitizeProxyUrl -Value ([string]$env:HTTPS_PROXY)
    $envNoProxy = [string]$env:NO_PROXY

    # Detect mismatches
    $normWinHttp = Normalize-WUTProxyString -Raw $winHttpProxy
    $normCu = if ($cuProxyEnable -eq 1) { Normalize-WUTProxyString -Raw $cuProxyServer } else { '' }
    $normSys = if ($sysProxyAvailable -and $sysProxyEnable -eq 1) { Normalize-WUTProxyString -Raw $sysProxyServer } else { '' }

    $mismatchCuVsWinHttp = ($normWinHttp -ne $normCu)
    $mismatchSysVsWinHttp = ($sysProxyAvailable -and ($normWinHttp -ne $normSys))
    $wsusMissingFromBypass = $false

    if (-not [string]::IsNullOrEmpty($winHttpProxy) -and $Context.PolicyState -and -not [string]::IsNullOrEmpty($Context.PolicyState.WUServer)) {
        $effectiveForWsus = Resolve-WUTProxyForUrl -Url $Context.PolicyState.WUServer -ProxyServer $winHttpProxy -BypassList $winHttpBypass
        if (-not [string]::IsNullOrEmpty($effectiveForWsus)) {
            $wsusMissingFromBypass = $true
        }
    }

    # WPAD DNS check
    $wpadDnsOk = $null
    $wpadEnabled = ($winHttpAutoDetect -or $cuAutoDetect -eq 1 -or $sysAutoDetect -eq 1)
    if ($wpadEnabled) {
        $wpadIps = @(& $p.ResolveDns 'wpad')
        $wpadDnsOk = ($wpadIps.Count -gt 0)
    }

    # PAC URL check (static rule extraction)
    $pacUrl = if (-not [string]::IsNullOrEmpty($winHttpAutoConfig)) { $winHttpAutoConfig }
        elseif (-not [string]::IsNullOrEmpty($sysAutoConfigUrl)) { $sysAutoConfigUrl }
        elseif (-not [string]::IsNullOrEmpty($cuAutoConfigUrl)) { $cuAutoConfigUrl }
        else { '' }
    $pacReachable = $null
    $pacProxies = @()
    $pacEmpty = $false
    $pacError = ''
    if (-not [string]::IsNullOrEmpty($pacUrl)) {
        if ($p.ContainsKey('GetPacContent') -and $null -ne $p.GetPacContent) {
            $pacResp = & $p.GetPacContent -Url $pacUrl -TimeoutSeconds 8 -MaxBytes 262144
            $pacReachable = [bool]$pacResp.Reachable
            if ($pacReachable) {
                $pacBody = [string]$pacResp.Body
                if ([string]::IsNullOrWhiteSpace($pacBody)) {
                    $pacEmpty = $true
                } else {
                    $dirs = Get-WUTPacDirectives -PacContent $pacBody
                    $pacProxies = @($dirs.Proxies)
                }
            } else {
                $pacError = if ($pacResp.Error) { [string]$pacResp.Error } else { "HTTP $($pacResp.HttpStatus)" }
            }
        } else {
            $pacProbe = & $p.InvokeEndpointProbe -Profile 'Current' -EndpointName 'PAC-AutoConfig' -Url $pacUrl `
                -Purpose 'Proxy PAC File' -ProxyUrl '' -CheckRange $false -TimeoutSeconds 8 -ExpectedCorporateCA ''
            $pacReachable = ($pacProbe.DnsResolved -and $pacProbe.TcpConnected -and $pacProbe.HttpStatus -ge 200 -and $pacProbe.HttpStatus -lt 400)
            if (-not $pacReachable) {
                $pacError = if ($pacProbe.ErrorDetail) { $pacProbe.ErrorDetail } else { "HTTP $($pacProbe.HttpStatus)" }
            }
            if ($pacProbe.RawHeaders -and $pacProbe.RawHeaders.ContainsKey('X-Mock-PacBody')) {
                $dirs = Get-WUTPacDirectives -PacContent ([string]$pacProbe.RawHeaders['X-Mock-PacBody'])
                $pacProxies = @($dirs.Proxies)
            }
        }
    }

    $proxyState = [PSCustomObject]@{
        WinHttpAccess         = $winHttpAccess
        WinHttpProxy          = $winHttpProxy
        WinHttpBypass         = $winHttpBypass
        WinHttpAutoConfig     = $winHttpAutoConfig
        WinHttpAutoDetect     = $winHttpAutoDetect
        WinHttpRaw            = $winHttpRaw
        CurrentUserEnabled    = ($cuProxyEnable -eq 1)
        CurrentUserProxy      = $cuProxyServer
        CurrentUserBypass     = $cuProxyOverride
        CurrentUserPac        = $cuAutoConfigUrl
        CurrentUserAutoDetect = ($cuAutoDetect -eq 1)
        SystemRegAvailable    = $sysProxyAvailable
        SystemEnabled         = ($sysProxyEnable -eq 1)
        SystemProxy           = $sysProxyServer
        SystemPac             = $sysAutoConfigUrl
        SystemAutoDetect      = ($sysAutoDetect -eq 1)
        ProxySettingsPerUser  = $proxySettingsPerUser
        EnvHttpProxy          = $envHttp
        EnvHttpsProxy         = $envHttps
        EnvNoProxy            = $envNoProxy
        MismatchCuVsWinHttp   = $mismatchCuVsWinHttp
        MismatchSysVsWinHttp  = $mismatchSysVsWinHttp
        WsusMissingFromBypass = $wsusMissingFromBypass
        WpadEnabled           = $wpadEnabled
        WpadDnsOk             = $wpadDnsOk
        PacUrl                = $pacUrl
        PacReachable          = $pacReachable
        PacProxies            = $pacProxies
        PacError              = $pacError
        BaselineDrift         = @()
    }
    $Context.ProxyState = $proxyState

    # Check 1: WinHTTP Proxy Summary
    $whSummary = if ([string]::IsNullOrEmpty($winHttpProxy)) {
        "WinHTTP mode: $winHttpAccess (no static proxy configured)"
    } else {
        "WinHTTP proxy: $winHttpProxy | Bypass: $(if ($winHttpBypass) { $winHttpBypass } else { '<none>' })"
    }
    Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-001' -Category 'Proxy' `
        -Name 'WinHTTP System Proxy Configuration' -Status 'Info' -Summary $whSummary `
        -Evidence @{
            AccessType = $winHttpAccess
            Proxy      = $winHttpProxy
            Bypass     = $winHttpBypass
            AutoConfig = $winHttpAutoConfig
            AutoDetect = $winHttpAutoDetect
        })

    # Check 2: WinHTTP vs WinINET CurrentUser / SYSTEM mismatch
    if ($mismatchCuVsWinHttp) {
        $cuDesc = if ($cuProxyEnable -eq 1 -and $cuProxyServer) { $cuProxyServer } else { 'DIRECT' }
        $whDesc = if ($winHttpProxy) { $winHttpProxy } else { 'DIRECT' }
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-002' -Category 'Proxy' `
            -Name 'WinHTTP vs WinINET (User) Proxy Alignment' -Status 'Fail' `
            -Summary "Proxy mismatch: WinHTTP='$whDesc' vs CurrentUser WinINET='$cuDesc'." `
            -Details 'Windows Update runs as NT AUTHORITY\SYSTEM using WinHTTP. Browsers use WinINET. When they differ, web browsing works while Windows Update fails.' `
            -Evidence @{ WinHTTP = $whDesc; CurrentUserWinINET = $cuDesc } `
            -RemediationIds @('REM-WINHTTP-IMPORT', 'REM-WINHTTP-SET'))
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-002' -Category 'Proxy' `
            -Name 'WinHTTP vs WinINET (User) Proxy Alignment' -Status 'Pass' `
            -Summary 'WinHTTP and CurrentUser WinINET proxy settings are aligned.')
    }

    # Check 3: HKU\.DEFAULT (SYSTEM WinINET)
    if (-not $Context.IsElevated) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-003' -Category 'Proxy' `
            -Name 'SYSTEM WinINET Proxy (HKU\.DEFAULT)' -Status 'Skipped' `
            -Summary 'Skipped (requires Administrator elevation to read HKU\.DEFAULT).')
    } elseif ($mismatchSysVsWinHttp) {
        $sDesc = if ($sysProxyEnable -eq 1 -and $sysProxyServer) { $sysProxyServer } else { 'DIRECT' }
        $whDesc = if ($winHttpProxy) { $winHttpProxy } else { 'DIRECT' }
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-003' -Category 'Proxy' `
            -Name 'SYSTEM WinINET Proxy (HKU\.DEFAULT)' -Status 'Warning' `
            -Summary "WinHTTP='$whDesc' differs from HKU\.DEFAULT WinINET='$sDesc'." `
            -Details 'BITS and certain SYSTEM components read HKU\.DEFAULT when WinHTTP fallback occurs.' `
            -Evidence @{ WinHTTP = $whDesc; SystemWinINET = $sDesc })
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-003' -Category 'Proxy' `
            -Name 'SYSTEM WinINET Proxy (HKU\.DEFAULT)' -Status 'Pass' `
            -Summary 'HKU\.DEFAULT WinINET proxy settings are consistent with WinHTTP.')
    }

    # Check 4: WSUS Missing from WinHTTP Bypass List
    if ($wsusMissingFromBypass) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-004' -Category 'Proxy' `
            -Name 'WSUS Proxy Bypass Configuration' -Status 'Fail' `
            -Summary "WSUS host '$($Context.PolicyState.WsusHost)' is NOT in the WinHTTP bypass list while proxy '$winHttpProxy' is active." `
            -Details 'Traffic to the internal WSUS server is being routed through the corporate proxy, which frequently causes 403/502/504 or 407 failures.' `
            -Evidence @{ WsusHost = $Context.PolicyState.WsusHost; WinHttpProxy = $winHttpProxy; CurrentBypass = $winHttpBypass } `
            -RemediationIds @('REM-WINHTTP-BYPASS-WSUS'))
    } elseif ($Context.PolicyState -and -not [string]::IsNullOrEmpty($Context.PolicyState.WUServer) -and -not [string]::IsNullOrEmpty($winHttpProxy)) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-004' -Category 'Proxy' `
            -Name 'WSUS Proxy Bypass Configuration' -Status 'Pass' `
            -Summary "WSUS host '$($Context.PolicyState.WsusHost)' properly bypasses WinHTTP proxy.")
    }

    # Check 5: WPAD & PAC Health
    if ($wpadEnabled) {
        if ($wpadDnsOk) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-005' -Category 'Proxy' `
                -Name 'WPAD Auto-Detection DNS' -Status 'Pass' -Summary 'WPAD enabled and hostname "wpad" resolves in DNS.')
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-005' -Category 'Proxy' `
                -Name 'WPAD Auto-Detection DNS' -Status 'Fail' `
                -Summary 'WPAD (AutoDetect) is enabled, but "wpad" failed to resolve in DNS.' `
                -ErrorCodes @('0x80072f9a') -RemediationIds @('REM-WINHTTP-SET', 'REM-WINHTTP-RESET'))
        }
    }

    if (-not [string]::IsNullOrEmpty($pacUrl)) {
        if ($pacReachable -and $pacEmpty) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-006' -Category 'Proxy' `
                -Name 'PAC Auto-Config Script Reachability' -Status 'Warning' `
                -Summary "PAC script returned HTTP 2xx but body was empty: $pacUrl" `
                -Evidence @{ PacUrl = $pacUrl } -RemediationIds @('REM-WINHTTP-SET', 'REM-WINHTTP-RESET'))
        } elseif ($pacReachable) {
            $pacNote = "PAC script reachable: $pacUrl"
            if ($pacProxies.Count -gt 0) { $pacNote += " (discovered proxies: $($pacProxies -join ', '))" }
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-006' -Category 'Proxy' `
                -Name 'PAC Auto-Config Script Reachability' -Status 'Pass' -Summary $pacNote `
                -Evidence @{ PacUrl = $pacUrl; DiscoveredProxies = $pacProxies })
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-006' -Category 'Proxy' `
                -Name 'PAC Auto-Config Script Reachability' -Status 'Critical' `
                -Summary "Configured PAC script is unreachable: $pacUrl ($pacError)" `
                -ErrorCodes @('0x80072f92', '0x80072f94') -RemediationIds @('REM-WINHTTP-SET', 'REM-WINHTTP-RESET'))
        }
    }

    # Check 6: Environment variables & ProxySettingsPerUser note
    if (-not [string]::IsNullOrEmpty($envHttp) -or -not [string]::IsNullOrEmpty($envHttps)) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-007' -Category 'Proxy' `
            -Name 'Environment Variable Proxies' -Status 'Info' `
            -Summary "Env proxies detected: HTTP_PROXY='$envHttp', HTTPS_PROXY='$envHttps', NO_PROXY='$envNoProxy' (note: WUA ignores env vars).")
    }

    # Check 7: Baseline Proxy Drift
    if ($null -ne $Context.Baseline) {
        $drifts = @()
        $b = $Context.Baseline
        if (-not [string]::IsNullOrEmpty($b.ExpectedWinHttpProxy)) {
            $expNorm = Normalize-WUTProxyString -Raw $b.ExpectedWinHttpProxy
            if ($normWinHttp -ne $expNorm) {
                $drifts += "WinHTTP proxy drift: expected '$($b.ExpectedWinHttpProxy)', actual '$(if ($winHttpProxy) { $winHttpProxy } else { 'DIRECT' })'."
            }
        }
        foreach ($bp in $b.ExpectedWinHttpBypass) {
            if ($winHttpBypass -notlike "*$bp*") {
                $drifts += "WinHTTP bypass missing baseline entry '$bp'."
            }
        }
        $proxyState.BaselineDrift = $drifts
        if ($drifts.Count -gt 0) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-008' -Category 'Proxy' `
                -Name 'Proxy Baseline Drift' -Status 'Warning' -Summary ($drifts -join ' ') `
                -Evidence @{ Drifts = $drifts; Config = $b.SourcePath } -RemediationIds @('REM-WINHTTP-SET'))
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'PRX-008' -Category 'Proxy' `
                -Name 'Proxy Baseline Drift' -Status 'Pass' -Summary 'WinHTTP proxy and bypass list match baseline configuration.')
        }
    }

    $Context.RawArtifacts['proxy-snapshot.txt'] = "=== WinHTTP ===`r`n$winHttpRaw`r`nParsed AccessType=$winHttpAccess Proxy=$winHttpProxy Bypass=$winHttpBypass AutoConfig=$winHttpAutoConfig AutoDetect=$winHttpAutoDetect`r`n=== WinINET CurrentUser ===`r`nEnable=$cuProxyEnable Proxy=$cuProxyServer Bypass=$cuProxyOverride PAC=$cuAutoConfigUrl AutoDetect=$cuAutoDetect`r`n=== WinINET SYSTEM (.DEFAULT) ===`r`nAvailable=$sysProxyAvailable Enable=$sysProxyEnable Proxy=$sysProxyServer PAC=$sysAutoConfigUrl AutoDetect=$sysAutoDetect"
}
