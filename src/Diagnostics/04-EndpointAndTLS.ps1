# WU-T Diagnostic Module 04: Live Endpoint Matrix, A/B Proxy Comparison, TLS/MITM & SYSTEM Probe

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

function Invoke-WUTDiagEndpointAndTLS {
    param([Parameter(Mandatory = $true)][object]$Context)

    $p = $Context.Providers
    $targets = Get-WUTTargetEndpointMatrix -Context $Context
    $expectedCA = if ($Context.Baseline) { [string]$Context.Baseline.ExpectedCorporateCA } else { '' }
    $timeoutSec = [int]$Context.Options.TimeoutSeconds
    $curWinHttpProxy = if ($Context.ProxyState) { [string]$Context.ProxyState.WinHttpProxy } else { '' }
    $curWinHttpBypass = if ($Context.ProxyState) { [string]$Context.ProxyState.WinHttpBypass } else { '' }

    # Profile 1: Current (effective WinHTTP proxy per target URL respecting bypass list)
    foreach ($t in $targets) {
        $effProxy = Resolve-WUTProxyForUrl -Url $t.Url -ProxyServer $curWinHttpProxy -BypassList $curWinHttpBypass
        $res = & $p.InvokeEndpointProbe -Profile 'Current' -EndpointName $t.Name -Url $t.Url -Purpose $t.Purpose `
            -ProxyUrl $effProxy -CheckRange ([bool]$t.CheckRange) -TimeoutSeconds $timeoutSec -ExpectedCorporateCA $expectedCA
        Add-WUTEndpointResult -Context $Context -Result $res
    }

    # Profile 2: A/B TestProxy (-TestProxy <url>)
    if (-not [string]::IsNullOrEmpty($Context.Options.TestProxyRaw)) {
        $tp = $Context.Options.TestProxyRaw
        foreach ($t in $targets) {
            $effProxy = Resolve-WUTProxyForUrl -Url $t.Url -ProxyServer $tp -BypassList ''
            $res = & $p.InvokeEndpointProbe -Profile 'TestProxy' -EndpointName $t.Name -Url $t.Url -Purpose $t.Purpose `
                -ProxyUrl $effProxy -CheckRange ([bool]$t.CheckRange) -TimeoutSeconds $timeoutSec -ExpectedCorporateCA $expectedCA
            Add-WUTEndpointResult -Context $Context -Result $res
        }
    }

    # Profile 3: A/B TestDirect (-TestDirect)
    if ($Context.Options.TestDirect) {
        foreach ($t in $targets) {
            $res = & $p.InvokeEndpointProbe -Profile 'TestDirect' -EndpointName $t.Name -Url $t.Url -Purpose $t.Purpose `
                -ProxyUrl '' -CheckRange ([bool]$t.CheckRange) -TimeoutSeconds $timeoutSec -ExpectedCorporateCA $expectedCA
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
                    Add-WUTEndpointResult -Context $Context -Result (New-WUTEndpointResult -Profile 'System' `
                        -Endpoint ([string]$sr.Endpoint) -Url ([string]$sr.Url) -Purpose ([string]$sr.Purpose) `
                        -ProxyUsed $(if ($curWinHttpProxy) { Invoke-WUTSanitizeProxyUrl -Value $curWinHttpProxy } else { 'DIRECT' }) `
                        -DnsResolved $true -TcpConnected ($sr.HttpStatus -gt 0) -HttpStatus ([int]$sr.HttpStatus) `
                        -ProxyAuthRequired ([bool]$sr.ProxyAuthRequired) -LatencyMs ([int]$sr.LatencyMs) `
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

    # Check NET-002: SSL Inspection / MITM
    if ($mitmUntrusted.Count -gt 0) {
        $vendors = @(($mitmUntrusted | ForEach-Object { $_.SslInspectionVendor } | Select-Object -Unique)) -join ', '
        $issuers = @(($mitmUntrusted | ForEach-Object { $_.CertIssuer } | Select-Object -Unique)) -join '; '
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-002' -Category 'Network/TLS' `
            -Name 'TLS Certificate & SSL Inspection' -Status 'Critical' `
            -Summary "Untrusted SSL-inspection MITM certificate detected ($vendors) on $($mitmUntrusted.Count) endpoint(s)." `
            -Details "Observed Issuer(s): $issuers. Install corporate Root CA in LocalMachine\Root or bypass SSL inspection for Windows Update endpoints." `
            -ErrorCodes @('0x80072f0d', '0x800b0109'))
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

    # Check NET-005: Overall Endpoint Matrix Status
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
    if ($wsusFailed.Count -eq 0 -and $muFailed.Count -eq 0 -and $auth407.Count -eq 0 -and $mitmUntrusted.Count -eq 0 -and $rangeFailed.Count -eq 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'NET-006' -Category 'Network/TLS' `
            -Name 'Endpoint Reachability Matrix' -Status 'Pass' `
            -Summary "All $($curResults.Count) target endpoint(s) passed reachability checks.")
    }

    # Check NET-AB: A/B comparison summary if alternate proxy or direct was tested
    foreach ($altProfile in @('TestProxy', 'TestDirect')) {
        $altRes = @($Context.EndpointResults | Where-Object { $_.Profile -eq $altProfile })
        if ($altRes.Count -gt 0) {
            $curPass = @($curResults | Where-Object { $_.Status -in @('Pass', 'Warning') }).Count
            $altPass = @($altRes | Where-Object { $_.Status -in @('Pass', 'Warning') }).Count
            $abStatus = if ($altPass -gt $curPass) { 'Info' } else { 'Info' }
            $abSummary = "$altProfile passed $altPass/$($altRes.Count) endpoints vs Current $curPass/$($curResults.Count)."
            if ($altPass -gt $curPass) {
                $abSummary += " Alternate path resolves connectivity issues!"
            }
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId "NET-AB-$altProfile" -Category 'Network/TLS' `
                -Name "A/B Comparison ($altProfile vs Current)" -Status $abStatus -Summary $abSummary `
                -Evidence @{ CurrentPass = $curPass; AltPass = $altPass; Total = $altRes.Count })
        }
    }
}
