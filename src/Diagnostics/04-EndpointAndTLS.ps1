# WU-T Diagnostic Module 04: Live Endpoint Matrix, Dead-Proxy Short-Circuit, Parallel Probing, A/B Proxy Comparison, TLS/MITM & SYSTEM Probe

function Get-WUTTargetEndpointMatrix {
    param([Parameter(Mandatory = $true)][object]$Context)

    $targets = New-Object System.Collections.Generic.List[object]
    $pol = $Context.PolicyState
    $includeMU = $true
    $includeWsus = $false

    if ($null -ne $pol) {
        if ($pol.DetectedMode -eq 'WSUS' -and $pol.DoNotConnectInternet -eq 1) {
            $includeMU = $false
            $includeWsus = $true
        } elseif ($pol.DetectedMode -eq 'WSUS' -or -not [string]::IsNullOrEmpty($pol.WUServer)) {
            $includeWsus = $true
            $includeMU = $true
        }
    }

    if ($includeWsus -and $null -ne $pol -and -not [string]::IsNullOrEmpty($pol.WUServer)) {
        $base = $pol.WUServer.TrimEnd('/')
        $targets.Add([PSCustomObject]@{ Name = 'WSUS Root'; Url = "$base/"; Purpose = 'WSUS Server Reachability'; CheckRange = $false })
        $targets.Add([PSCustomObject]@{ Name = 'WSUS ClientWebService'; Url = "$base/ClientWebService/client.asmx"; Purpose = 'WSUS SOAP Scan Endpoint'; CheckRange = $false })
        $targets.Add([PSCustomObject]@{ Name = 'WSUS SimpleAuth'; Url = "$base/SimpleAuthWebService/SimpleAuth.asmx"; Purpose = 'WSUS Targeting Auth'; CheckRange = $false })
        $targets.Add([PSCustomObject]@{ Name = 'WSUS Content'; Url = "$base/Content/"; Purpose = 'WSUS Update Content CDN'; CheckRange = $true })
        if (-not [string]::IsNullOrEmpty($pol.WUStatusServer) -and $pol.WUStatusServer.TrimEnd('/') -ne $base) {
            $sBase = $pol.WUStatusServer.TrimEnd('/')
            $targets.Add([PSCustomObject]@{ Name = 'WSUS StatusServer'; Url = "$sBase/ReportingWebService/ReportingWebService.asmx"; Purpose = 'WSUS Reporting'; CheckRange = $false })
        }
    }

    if ($includeMU) {
        $targets.Add([PSCustomObject]@{ Name = 'MU FE2 Metadata'; Url = 'https://fe2.update.microsoft.com/v6/ClientWebService/client.asmx'; Purpose = 'Windows Update Detection'; CheckRange = $false })
        $targets.Add([PSCustomObject]@{ Name = 'MU FE3 Delivery'; Url = 'https://fe3cr.delivery.mp.microsoft.com/ClientWebService/client.asmx'; Purpose = 'Modern WU Metadata'; CheckRange = $false })
        $targets.Add([PSCustomObject]@{ Name = 'MU SLS Redirector'; Url = 'https://sls.update.microsoft.com/'; Purpose = 'Service Locator Service'; CheckRange = $false })
        $targets.Add([PSCustomObject]@{ Name = 'MU Download CDN (Range)'; Url = 'http://ctldl.windowsupdate.com/msdownload/update/v3/static/trustedr/en/authrootstl.cab'; Purpose = 'CDN Download & HTTP 206 Range'; CheckRange = $true })
        $targets.Add([PSCustomObject]@{ Name = 'MU Delivery CDN (HTTPS)'; Url = 'https://dl.delivery.mp.microsoft.com/'; Purpose = 'HTTPS Update Payload CDN'; CheckRange = $false })
        $targets.Add([PSCustomObject]@{ Name = 'Microsoft CRL'; Url = 'http://crl.microsoft.com/'; Purpose = 'Cert Revocation (CRL)'; CheckRange = $false })
        $targets.Add([PSCustomObject]@{ Name = 'DigiCert OCSP'; Url = 'http://ocsp.digicert.com/'; Purpose = 'Cert Revocation (OCSP)'; CheckRange = $false })
    }

    if ($null -ne $Context.Baseline -and $Context.Baseline.ExtraEndpoints.Count -gt 0) {
        foreach ($ep in $Context.Baseline.ExtraEndpoints) {
            $epUrl = if ($ep -is [string]) { $ep } else { [string]$ep.url }
            $epName = if ($ep -is [string]) { "Custom ($epUrl)" } elseif ($ep.name) { [string]$ep.name } else { $epUrl }
            $epRange = if ($ep -isnot [string] -and $null -ne $ep.checkRange) { [bool]$ep.checkRange } else { $false }
            if (-not [string]::IsNullOrEmpty($epUrl)) {
                $targets.Add([PSCustomObject]@{ Name = $epName; Url = $epUrl; Purpose = 'Baseline Custom Endpoint'; CheckRange = $epRange })
            }
        }
    }

    return @($targets.ToArray())
}

function Invoke-WUTEndpointProbeBatch {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [Parameter(Mandatory = $true)][string]$Profile,
        [Parameter(Mandatory = $true)][array]$Items,
        [int]$TimeoutSeconds = 15,
        [string]$ExpectedCorporateCA = '',
        [int]$MaxConcurrency = 6
    )

    if ($null -eq $Items -or $Items.Count -eq 0) { return @() }
    $p = $Context.Providers
    $results = New-Object System.Collections.Generic.List[object]

    # Pre-flight dead-proxy check per distinct non-empty proxy host:port (avoids N x TimeoutSeconds hangs)
    $deadProxyReasons = @{}
    $remaining = New-Object System.Collections.Generic.List[object]
    $seenProxies = @{}

    foreach ($item in $Items) {
        $px = [string]$item.ProxyUrl
        $pxKey = ''
        if (-not [string]::IsNullOrEmpty($px)) {
            try {
                $pu = New-Object System.Uri($px)
                $pxKey = ($pu.Host.ToLowerInvariant() + ':' + $(if ($pu.Port -gt 0) { $pu.Port } else { 8080 }))
            } catch {
                $pxKey = $px.ToLowerInvariant()
            }
        }

        if (-not [string]::IsNullOrEmpty($pxKey) -and $deadProxyReasons.ContainsKey($pxKey)) {
            $reason = $deadProxyReasons[$pxKey]
            $results.Add((New-WUTEndpointResult -Profile $Profile -Endpoint $item.Target.Name -Url $item.Target.Url `
                -Purpose $item.Target.Purpose -ProxyUsed (Invoke-WUTSanitizeProxyUrl -Value $px) `
                -DnsResolved $false -TcpConnected $false -LatencyMs 0 -Status 'Critical' `
                -ErrorDetail "Short-circuited: proxy $pxKey unreachable ($reason)"))
            continue
        }

        if (-not [string]::IsNullOrEmpty($pxKey) -and -not $seenProxies.ContainsKey($pxKey)) {
            $seenProxies[$pxKey] = $true
            $firstRes = & $p.InvokeEndpointProbe -Profile $Profile -EndpointName $item.Target.Name -Url $item.Target.Url `
                -Purpose $item.Target.Purpose -ProxyUrl $px -CheckRange ([bool]$item.Target.CheckRange) `
                -TimeoutSeconds $TimeoutSeconds -ExpectedCorporateCA $ExpectedCorporateCA
            $results.Add($firstRes)
            if ((-not $firstRes.DnsResolved) -or (-not $firstRes.TcpConnected)) {
                $deadProxyReasons[$pxKey] = if ($firstRes.ErrorDetail) { $firstRes.ErrorDetail } else { 'DNS/TCP failure' }
            }
            continue
        }

        $remaining.Add($item)
    }

    if ($remaining.Count -eq 0) {
        return @($results.ToArray())
    }

    # Use RunspacePool parallelism ONLY when using the real default provider in FullLanguage mode
    $canParallel = [bool]$Context.IsDefaultProviders -and (-not $Context.Options.NoParallel) -and ($Context.LanguageMode -eq 'FullLanguage') -and ($remaining.Count -gt 1)
    if ($canParallel) {
        $pool = $null
        $jobs = New-Object System.Collections.Generic.List[object]
        try {
            $iss = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
            foreach ($fnName in @('New-WUTEndpointResult', 'Invoke-WUTSanitizeProxyUrl', 'Test-WUTKnownSslInspectionIssuer', 'Read-WUTHttpHeaderBlock', 'Invoke-WUTRawEndpointProbe')) {
                $cmd = Get-Command -Name $fnName -CommandType Function -ErrorAction SilentlyContinue
                if ($null -ne $cmd) {
                    $iss.Commands.Add((New-Object System.Management.Automation.Runspaces.SessionStateFunctionEntry($fnName, $cmd.Definition)))
                }
            }
            $pool = [System.Management.Automation.Runspaces.RunspaceFactory]::CreateRunspacePool(1, [Math]::Min($MaxConcurrency, $remaining.Count), $iss, $Host)
            $pool.Open()

            $workerScript = {
                param($Prof, $Name, $Url, $Purp, $Proxy, $ChkRange, $Tout, $ExpCA)
                Invoke-WUTRawEndpointProbe -Profile $Prof -EndpointName $Name -Url $Url -Purpose $Purp `
                    -ProxyUrl $Proxy -CheckRange $ChkRange -TimeoutSeconds $Tout -ExpectedCorporateCA $ExpCA
            }

            foreach ($item in $remaining) {
                $ps = [PowerShell]::Create()
                $ps.RunspacePool = $pool
                $null = $ps.AddScript($workerScript).
                    AddArgument($Profile).
                    AddArgument([string]$item.Target.Name).
                    AddArgument([string]$item.Target.Url).
                    AddArgument([string]$item.Target.Purpose).
                    AddArgument([string]$item.ProxyUrl).
                    AddArgument([bool]$item.Target.CheckRange).
                    AddArgument($TimeoutSeconds).
                    AddArgument($ExpectedCorporateCA)
                $jobs.Add([PSCustomObject]@{ PS = $ps; Handle = $ps.BeginInvoke(); Item = $item })
            }

            foreach ($j in $jobs) {
                try {
                    $out = $j.PS.EndInvoke($j.Handle)
                    foreach ($r in $out) {
                        if ($null -ne $r) { $results.Add($r) }
                    }
                } catch {
                    $results.Add((New-WUTEndpointResult -Profile $Profile -Endpoint $j.Item.Target.Name -Url $j.Item.Target.Url `
                        -Purpose $j.Item.Target.Purpose -ProxyUsed (Invoke-WUTSanitizeProxyUrl -Value ([string]$j.Item.ProxyUrl)) `
                        -Status 'Critical' -ErrorDetail "Parallel probe error: $($_.Exception.Message)"))
                } finally {
                    $j.PS.Dispose()
                }
            }
            return @($results.ToArray())
        } catch {
            # Graceful fallback to sequential execution if runspace creation fails under hardened policy
            foreach ($j in $jobs) { try { $j.PS.Dispose() } catch {} }
        } finally {
            if ($null -ne $pool) { try { $pool.Close(); $pool.Dispose() } catch {} }
        }
    }

    # Sequential execution path (mocks, -NoParallel, Constrained Language Mode, or single item)
    foreach ($item in $remaining) {
        $res = & $p.InvokeEndpointProbe -Profile $Profile -EndpointName $item.Target.Name -Url $item.Target.Url `
            -Purpose $item.Target.Purpose -ProxyUrl $item.ProxyUrl -CheckRange ([bool]$item.Target.CheckRange) `
            -TimeoutSeconds $TimeoutSeconds -ExpectedCorporateCA $ExpectedCorporateCA
        $results.Add($res)
    }

    return @($results.ToArray())
}

function Invoke-WUTDiagEndpointAndTLS {
    param([Parameter(Mandatory = $true)][object]$Context)

    $p = $Context.Providers
    $targets = Get-WUTTargetEndpointMatrix -Context $Context
    $expectedCA = if ($Context.Baseline) { [string]$Context.Baseline.ExpectedCorporateCA } else { '' }
    $timeoutSec = [int]$Context.Options.TimeoutSeconds
    $curWinHttpProxy = if ($Context.ProxyState) { [string]$Context.ProxyState.WinHttpProxy } else { '' }
    $curWinHttpBypass = if ($Context.ProxyState) { [string]$Context.ProxyState.WinHttpBypass } else { '' }

    # Profile 1: Current (effective WinHTTP proxy per target URL respecting bypass list)
    $curItems = @($targets | ForEach-Object {
        [PSCustomObject]@{
            Target   = $_
            ProxyUrl = (Resolve-WUTProxyForUrl -Url $_.Url -ProxyServer $curWinHttpProxy -BypassList $curWinHttpBypass)
        }
    })
    foreach ($res in (Invoke-WUTEndpointProbeBatch -Context $Context -Profile 'Current' -Items $curItems -TimeoutSeconds $timeoutSec -ExpectedCorporateCA $expectedCA)) {
        Add-WUTEndpointResult -Context $Context -Result $res
    }

    # Profile 2: A/B TestProxy (-TestProxy <url>)
    if (-not [string]::IsNullOrEmpty($Context.Options.TestProxyRaw)) {
        $tp = $Context.Options.TestProxyRaw
        $tpItems = @($targets | ForEach-Object {
            [PSCustomObject]@{
                Target   = $_
                ProxyUrl = (Resolve-WUTProxyForUrl -Url $_.Url -ProxyServer $tp -BypassList '')
            }
        })
        foreach ($res in (Invoke-WUTEndpointProbeBatch -Context $Context -Profile 'TestProxy' -Items $tpItems -TimeoutSeconds $timeoutSec -ExpectedCorporateCA $expectedCA)) {
            Add-WUTEndpointResult -Context $Context -Result $res
        }
    }

    # Profile 3: A/B TestDirect (-TestDirect)
    if ($Context.Options.TestDirect) {
        $tdItems = @($targets | ForEach-Object {
            [PSCustomObject]@{ Target = $_; ProxyUrl = '' }
        })
        foreach ($res in (Invoke-WUTEndpointProbeBatch -Context $Context -Profile 'TestDirect' -Items $tdItems -TimeoutSeconds $timeoutSec -ExpectedCorporateCA $expectedCA)) {
            Add-WUTEndpointResult -Context $Context -Result $res
        }
    }

    # Profile 4: Opt-in NT AUTHORITY\SYSTEM live probe (-TestAsSystem)
    if ($Context.Options.TestAsSystem) {
        if (-not $Context.IsElevated) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-SYS' -Category 'Network/TLS' `
                -Name 'NT AUTHORITY\SYSTEM Proxy Probe' -Status 'Skipped' `
                -Summary 'Skipped: -TestAsSystem requires Administrator elevation.')
        } else {
            try {
                $sysResults = @(& $p.InvokeSystemProbe -Endpoints $targets -ProxyServer $curWinHttpProxy -BypassList $curWinHttpBypass -TimeoutSeconds 60)
                foreach ($sr in $sysResults) {
                    $statusVal = if ($sr.Status -in @('Pass', 'Warning', 'Fail', 'Critical', 'Skipped')) { [string]$sr.Status } else { 'Fail' }
                    $rangeVal = if ($sr.PSObject.Properties['RangeSupported']) { $sr.RangeSupported } else { $null }
                    Add-WUTEndpointResult -Context $Context -Result (New-WUTEndpointResult -Profile 'System' `
                        -Endpoint ([string]$sr.Endpoint) -Url ([string]$sr.Url) -Purpose ([string]$sr.Purpose) `
                        -ProxyUsed $(if ($curWinHttpProxy) { Invoke-WUTSanitizeProxyUrl -Value $curWinHttpProxy } else { 'DIRECT' }) `
                        -DnsResolved $true -TcpConnected ($sr.HttpStatus -gt 0) -HttpStatus ([int]$sr.HttpStatus) `
                        -RangeSupported $rangeVal -ProxyAuthRequired ([bool]$sr.ProxyAuthRequired) -LatencyMs ([int]$sr.LatencyMs) `
                        -Status $statusVal -ErrorDetail ([string]$sr.ErrorDetail))
                }
                $sys407 = @($sysResults | Where-Object { $_.ProxyAuthRequired -or $_.HttpStatus -eq 407 })
                $sysFail = @($sysResults | Where-Object { $_.Status -in @('Fail', 'Critical') })
                if ($sys407.Count -gt 0) {
                    Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-SYS' -Category 'Network/TLS' `
                        -Name 'NT AUTHORITY\SYSTEM Proxy Probe' -Status 'Critical' `
                        -Summary "SYSTEM context hit HTTP 407 Proxy Authentication Required on $($sys407.Count) endpoint(s)." `
                        -ErrorCodes @('0x8024401b'))
                } elseif ($sysFail.Count -gt 0) {
                    Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-SYS' -Category 'Network/TLS' `
                        -Name 'NT AUTHORITY\SYSTEM Proxy Probe' -Status 'Fail' `
                        -Summary "SYSTEM context failed on $($sysFail.Count) of $($sysResults.Count) endpoint(s).")
                } else {
                    Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-SYS' -Category 'Network/TLS' `
                        -Name 'NT AUTHORITY\SYSTEM Proxy Probe' -Status 'Pass' `
                        -Summary "All $($sysResults.Count) endpoint(s) succeeded under NT AUTHORITY\SYSTEM.")
                }
            } catch {
                Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-SYS' -Category 'Network/TLS' `
                    -Name 'NT AUTHORITY\SYSTEM Proxy Probe' -Status 'Warning' `
                    -Summary "SYSTEM probe execution failed: $($_.Exception.Message)")
            }
        }
    }

    # Summarize Current endpoint probe results into crisp CheckResults
    $curResults = @($Context.EndpointResults | Where-Object { $_.Profile -eq 'Current' })
    $auth407 = @($curResults | Where-Object { $_.ProxyAuthRequired -or $_.HttpStatus -eq 407 })
    $mitmUntrusted = @($curResults | Where-Object { $_.SslInspectionDetected -and (-not $_.RootCaTrusted -or $_.CertValid -eq $false) })
    $mitmTrusted = @($curResults | Where-Object { $_.SslInspectionDetected -and $_.RootCaTrusted -and $_.CertValid -ne $false })
    $tlsInvalidNonMitm = @($curResults | Where-Object { $null -ne $_.CertValid -and $_.CertValid -eq $false -and -not $_.SslInspectionDetected })
    $certExpiringSoon = @($curResults | Where-Object {
        if ([string]::IsNullOrEmpty($_.CertNotAfter)) { return $false }
        try {
            $expDt = [datetime]::Parse($_.CertNotAfter, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
            return (($expDt - (Get-Date).ToUniversalTime()).TotalDays -le 30)
        } catch { return $false }
    })
    $rangeFailed = @($curResults | Where-Object { $_.RangeSupported -eq $false })
    $crlFailed = @($curResults | Where-Object { $_.Purpose -match 'Revocation' -and $_.Status -in @('Fail', 'Critical') })
    $wsusFailed = @($curResults | Where-Object { $_.Endpoint -like 'WSUS*' -and $_.Status -in @('Fail', 'Critical') })
    $muFailed = @($curResults | Where-Object { $_.Endpoint -like 'MU*' -and $_.Purpose -notmatch 'Revocation' -and $_.Status -in @('Fail', 'Critical') })

    # Check NET-001: HTTP 407 Proxy Auth
    if ($auth407.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-001' -Category 'Network/TLS' `
            -Name 'Proxy Authentication (HTTP 407)' -Status 'Critical' `
            -Summary "HTTP 407 Proxy Auth Required on $($auth407.Count) endpoint(s): $(($auth407 | ForEach-Object { $_.Endpoint }) -join ', ')." `
            -ErrorCodes @('0x8024401b', '0x80200056'))
    }

    # Check NET-002: SSL Inspection / MITM / Non-MITM TLS Certificate Errors / Expiry
    if ($mitmUntrusted.Count -gt 0) {
        $vendors = @(($mitmUntrusted | ForEach-Object { $_.SslInspectionVendor } | Select-Object -Unique)) -join ', '
        $issuers = @(($mitmUntrusted | ForEach-Object { $_.CertIssuer } | Select-Object -Unique)) -join '; '
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-002' -Category 'Network/TLS' `
            -Name 'TLS Certificate & SSL Inspection' -Status 'Critical' `
            -Summary "Untrusted SSL-inspection MITM certificate detected ($vendors) on $($mitmUntrusted.Count) endpoint(s)." `
            -Details "Observed Issuer(s): $issuers. Install corporate Root CA in LocalMachine\Root or bypass SSL inspection for Windows Update endpoints." `
            -ErrorCodes @('0x80072f0d', '0x800b0109'))
    } elseif ($tlsInvalidNonMitm.Count -gt 0) {
        $eps = ($tlsInvalidNonMitm | ForEach-Object { "$($_.Endpoint) ($($_.ErrorDetail))" }) -join '; '
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-002' -Category 'Network/TLS' `
            -Name 'TLS Certificate Validation' -Status 'Critical' `
            -Summary "Invalid/untrusted TLS certificate on $($tlsInvalidNonMitm.Count) endpoint(s): $eps" `
            -ErrorCodes @('0x80072f06', '0x80072f8f', '0x80072f0d'))
    } elseif ($certExpiringSoon.Count -gt 0) {
        $eps = ($certExpiringSoon | ForEach-Object { "$($_.Endpoint) (expires $($_.CertNotAfter))" }) -join '; '
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-002' -Category 'Network/TLS' `
            -Name 'TLS Certificate Expiry' -Status 'Warning' `
            -Summary "TLS certificate expiring within 30 days on $($certExpiringSoon.Count) endpoint(s): $eps")
    } elseif ($mitmTrusted.Count -gt 0) {
        $vendors = @(($mitmTrusted | ForEach-Object { $_.SslInspectionVendor } | Select-Object -Unique)) -join ', '
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-002' -Category 'Network/TLS' `
            -Name 'TLS Certificate & SSL Inspection' -Status 'Warning' `
            -Summary "SSL inspection detected ($vendors), Root CA is currently trusted. Microsoft recommends bypassing SSL inspection for MU endpoints." `
            -Details 'SSL inspection frequently causes intermittent CAB hash failures (0x80246002) or connection resets (0x80072efe).')
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-002' -Category 'Network/TLS' `
            -Name 'TLS Certificate & SSL Inspection' -Status 'Pass' `
            -Summary 'All HTTPS endpoints presented valid, non-intercepted TLS certificates.')
    }

    # Check NET-003: CDN HTTP Range (206 Partial Content) support
    $rangeTested = @($curResults | Where-Object { $null -ne $_.RangeSupported })
    if ($rangeFailed.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-003' -Category 'Network/TLS' `
            -Name 'CDN HTTP Range / 206 Support' -Status 'Critical' `
            -Summary "Proxy/server returned HTTP 200 instead of 206 Partial Content on $($rangeFailed.Count) CDN endpoint(s)." `
            -Details 'BITS requires HTTP/1.1 byte-range (206) support to download Windows Updates.' `
            -ErrorCodes @('0x80200013', '0x80200014'))
    } elseif ($rangeTested.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-003' -Category 'Network/TLS' `
            -Name 'CDN HTTP Range / 206 Support' -Status 'Pass' `
            -Summary 'CDN endpoints properly support HTTP 206 Partial Content Range requests.')
    }

    # Check NET-004: CRL / OCSP Reachability
    if ($crlFailed.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-004' -Category 'Network/TLS' `
            -Name 'CRL / OCSP Revocation Endpoints' -Status 'Warning' `
            -Summary "Revocation check endpoint(s) unreachable: $(($crlFailed | ForEach-Object { $_.Endpoint }) -join ', ')." `
            -ErrorCodes @('0x80072f19', '0x80092013'))
    }

    # Check NET-005 / NET-006: Overall Endpoint Matrix Status
    if ($wsusFailed.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-005' -Category 'Network/TLS' `
            -Name 'WSUS Endpoint Reachability' -Status 'Critical' `
            -Summary "$($wsusFailed.Count) WSUS endpoint(s) failed: $(($wsusFailed | ForEach-Object { "$($_.Endpoint) [$($_.HttpStatus)]" }) -join ', ').")
    }
    if ($muFailed.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-006' -Category 'Network/TLS' `
            -Name 'Microsoft Update Endpoint Reachability' -Status 'Critical' `
            -Summary "$($muFailed.Count) Microsoft Update endpoint(s) failed: $(($muFailed | ForEach-Object { "$($_.Endpoint) [$($_.HttpStatus)]" }) -join ', ').")
    }
    if ($wsusFailed.Count -eq 0 -and $muFailed.Count -eq 0 -and $auth407.Count -eq 0 -and $mitmUntrusted.Count -eq 0 -and $tlsInvalidNonMitm.Count -eq 0 -and $rangeFailed.Count -eq 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-006' -Category 'Network/TLS' `
            -Name 'Endpoint Reachability Matrix' -Status 'Pass' `
            -Summary "All $($curResults.Count) target endpoint(s) passed reachability checks.")
    }

    # Check NET-AB: A/B comparison summary if alternate proxy or direct was tested
    $abList = @()
    foreach ($altProfile in @('TestProxy', 'TestDirect')) {
        $altRes = @($Context.EndpointResults | Where-Object { $_.Profile -eq $altProfile })
        if ($altRes.Count -gt 0) {
            $curPass = @($curResults | Where-Object { $_.Status -in @('Pass', 'Warning') }).Count
            $altPass = @($altRes | Where-Object { $_.Status -in @('Pass', 'Warning') }).Count
            $abImproved = ($altPass -gt $curPass)
            $abStatus = if ($abImproved) { 'Pass' } else { 'Info' }
            $abSummary = "$altProfile passed $altPass/$($altRes.Count) endpoints vs Current $curPass/$($curResults.Count)."
            if ($abImproved) {
                $abSummary += ' Alternate path resolves connectivity issues!'
            }
            $abList += [PSCustomObject]@{
                Profile      = $altProfile
                CurrentPass  = $curPass
                AltPass      = $altPass
                Total        = $altRes.Count
                Improved     = $abImproved
                Summary      = $abSummary
            }
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId "NET-AB-$altProfile" -Category 'Network/TLS' `
                -Name "A/B Comparison ($altProfile vs Current)" -Status $abStatus -Summary $abSummary `
                -Evidence @{ CurrentPass = $curPass; AltPass = $altPass; Total = $altRes.Count; Improved = $abImproved })
        }
    }
    $Context.ABSummary = $abList
}
