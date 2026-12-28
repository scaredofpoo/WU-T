# WU-T Cross-Layer Root-Cause Correlation Engine (20+ rules + Network Escalation builder)

function Test-WUTHasErrorCode {
    param([object]$Context, [string[]]$Codes)
    if ($null -eq $Context.LogsState -or $null -eq $Context.LogsState.DecodedErrors) { return $false }
    $logCodes = @($Context.LogsState.DecodedErrors | ForEach-Object { [string]$_.Code })
    foreach ($c in $Codes) {
        if ($logCodes -contains (ConvertTo-WUTCanonicalErrorCode -Code $c)) { return $true }
    }
    return $false
}

function Get-WUTDecodedSubset {
    param([object]$Context, [string[]]$Codes)
    if ($null -eq $Context.LogsState -or $null -eq $Context.LogsState.DecodedErrors) { return @() }
    $canon = @($Codes | ForEach-Object { ConvertTo-WUTCanonicalErrorCode -Code $_ })
    return @($Context.LogsState.DecodedErrors | Where-Object { $canon -contains $_.Code })
}

function Invoke-WUTCorrelator {
    param([Parameter(Mandatory = $true)][object]$Context)

    $findings = New-Object System.Collections.Generic.List[object]
    $coveredCodes = @{}
    $markCovered = {
        param([string[]]$Codes)
        foreach ($c in $Codes) {
            $cn = ConvertTo-WUTCanonicalErrorCode -Code $c
            $coveredCodes[$cn] = $true
        }
    }

    $curEndpoints = @($Context.EndpointResults | Where-Object { $_.Profile -eq 'Current' })
    $sysEndpoints = @($Context.EndpointResults | Where-Object { $_.Profile -eq 'System' })
    $prx = $Context.ProxyState
    $pol = $Context.PolicyState
    $sys = $Context.SystemState
    $svc = $Context.ServicesState
    $str = $Context.StorageState
    $logs = $Context.LogsState

    # 1. RC-PROXY-407: HTTP 407 Proxy Authentication Required
    $ep407Cur = @($curEndpoints | Where-Object { $_.ProxyAuthRequired -or $_.HttpStatus -eq 407 })
    $ep407Sys = @($sysEndpoints | Where-Object { $_.ProxyAuthRequired -or $_.HttpStatus -eq 407 })
    $err407 = Test-WUTHasErrorCode -Context $Context -Codes @('0x8024401b', '0x80200056')
    if ($ep407Cur.Count -gt 0 -or $ep407Sys.Count -gt 0 -or $err407) {
        $ev = @()
        if ($ep407Cur.Count -gt 0) { $ev += "Current probe hit HTTP 407 on: $(($ep407Cur | ForEach-Object { $_.Endpoint }) -join ', ')" }
        if ($ep407Sys.Count -gt 0) { $ev += "NT AUTHORITY\SYSTEM probe hit HTTP 407 on: $(($ep407Sys | ForEach-Object { $_.Endpoint }) -join ', ')" }
        if ($ep407Cur.Count -eq 0 -and $ep407Sys.Count -gt 0) { $ev += 'User context succeeded while NT AUTHORITY\SYSTEM was rejected with HTTP 407!' }
        if ($err407) { $ev += 'Event/Reporting/BITS logs contain HTTP 407 proxy auth failure (0x8024401b / 0x80200056).' }
        $conf = if (($ep407Cur.Count -gt 0 -or $ep407Sys.Count -gt 0) -and $err407) { 98 } elseif ($ep407Sys.Count -gt 0 -or $ep407Cur.Count -gt 0) { 95 } else { 85 }
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-407' -Title 'Corporate Proxy Requiring Authentication (HTTP 407)' `
            -Severity 'Critical' -Confidence $conf -Category 'Proxy/Auth' `
            -Explanation 'Windows Update runs as NT AUTHORITY\SYSTEM and cannot answer interactive/user-based proxy authentication challenges (NTLM/Kerberos/Basic). Live probing and/or log evidence confirms HTTP 407 rejection.' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x8024401b', '0x80200056')) `
            -RemediationIds @('REM-WINHTTP-SET') -RequiresExternalTeam $true `
            -ExternalTeamAction 'Allow unauthenticated egress (proxy auth bypass) for Windows Update / Microsoft CDN FQDNs from this server subnet or machine account.'))
        & $markCovered @('0x8024401b', '0x80200056')
    }

    # 2. RC-PROXY-SSL-MITM: SSL Inspection / Untrusted Corporate CA
    $mitmBad = @($curEndpoints | Where-Object { $_.SslInspectionDetected -and (-not $_.RootCaTrusted -or $_.CertValid -eq $false) })
    $mitmWarn = @($curEndpoints | Where-Object { $_.SslInspectionDetected -and $_.RootCaTrusted -and $_.CertValid -ne $false })
    $errMitm = Test-WUTHasErrorCode -Context $Context -Codes @('0x80072f0d', '0x800b0109', '0x8024402f', '0x80072efe', '0x80072f8e')
    if ($mitmBad.Count -gt 0) {
        $vendors = @(($mitmBad | ForEach-Object { $_.SslInspectionVendor } | Select-Object -Unique)) -join ', '
        $issuers = @(($mitmBad | ForEach-Object { $_.CertIssuer } | Select-Object -Unique)) -join '; '
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-SSL-MITM' -Title "Untrusted SSL-Inspection MITM Certificate ($vendors)" `
            -Severity 'Critical' -Confidence 96 -Category 'TLS/MITM' `
            -Explanation 'HTTPS endpoints to Microsoft Update are being intercepted by a corporate SSL-inspection proxy presenting a certificate chain that this server does not trust.' `
            -Evidence @(
                "Affected endpoint(s): $(($mitmBad | ForEach-Object { $_.Endpoint }) -join ', ')",
                "Observed issuer(s): $issuers"
            ) -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80072f0d', '0x800b0109', '0x8024402f', '0x80072f8e')) `
            -RequiresExternalTeam $true `
            -ExternalTeamAction 'Bypass SSL/TLS inspection for Microsoft Update FQDNs (*.update.microsoft.com, *.delivery.mp.microsoft.com, *.windowsupdate.com) OR deploy the corporate Root CA to LocalMachine\Root via GPO.'))
        & $markCovered @('0x80072f0d', '0x800b0109', '0x8024402f', '0x80072f8e')
    } elseif ($mitmWarn.Count -gt 0 -and $errMitm) {
        $vendors = @(($mitmWarn | ForEach-Object { $_.SslInspectionVendor } | Select-Object -Unique)) -join ', '
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-SSL-MITM' -Title "SSL Inspection Interfering with Windows Update ($vendors)" `
            -Severity 'High' -Confidence 80 -Category 'TLS/MITM' `
            -Explanation 'SSL inspection is active on Microsoft Update traffic (trusted Root CA present), and logs show TLS/CAB/reset errors (0x8024402f / 0x80072efe).' `
            -Evidence @("SSL-inspected endpoints: $(($mitmWarn | ForEach-Object { $_.Endpoint }) -join ', ')") `
            -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x8024402f', '0x80072efe')) `
            -RequiresExternalTeam $true `
            -ExternalTeamAction 'Add SSL-inspection bypass exceptions for Microsoft Update and Delivery Optimization FQDNs.'))
        & $markCovered @('0x8024402f', '0x80072efe')
    }

    # 2b. RC-TLS-CERT-INVALID: Non-MITM invalid/expired/CN-mismatch TLS certificate (including HTTPS WSUS)
    $tlsBadNonMitm = @($curEndpoints | Where-Object { $null -ne $_.CertValid -and $_.CertValid -eq $false -and -not $_.SslInspectionDetected })
    if ($tlsBadNonMitm.Count -gt 0) {
        $ev = @($tlsBadNonMitm | ForEach-Object { "$($_.Endpoint): $($_.ErrorDetail) (Issuer=$($_.CertIssuer), NotAfter=$($_.CertNotAfter))" })
        $findings.Add((New-WUTRootCause -Id 'RC-TLS-CERT-INVALID' -Title 'Invalid, Expired, or Untrusted TLS Certificate' `
            -Severity 'Critical' -Confidence 95 -Category 'TLS/SSL' `
            -Explanation 'An HTTPS endpoint (such as an internal HTTPS WSUS server or Microsoft Update host) presented a certificate that failed validation (expired, hostname/CN mismatch, or untrusted chain).' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80072f06', '0x80072f8f', '0x80072f0d')) `
            -RequiresExternalTeam $true `
            -ExternalTeamAction 'Renew/fix the TLS certificate on the WSUS server or verify corporate/root CA trust and system clock on this server.'))
        & $markCovered @('0x80072f06', '0x80072f8f', '0x80072f0d')
    }

    # 3. RC-PROXY-CDN-BLOCK: HTTP Range (206) stripped / CDN download block
    $rangeBad = @($curEndpoints | Where-Object { $null -ne $_.RangeSupported -and $_.RangeSupported -eq $false })
    $errRange = Test-WUTHasErrorCode -Context $Context -Codes @('0x80200013', '0x80200014', '0x80200011', '0x80246002')
    if ($rangeBad.Count -gt 0 -or (Test-WUTHasErrorCode -Context $Context -Codes @('0x80200013', '0x80200014'))) {
        $ev = @()
        if ($rangeBad.Count -gt 0) { $ev += "CDN endpoint returned HTTP 200 instead of 206 Partial Content: $(($rangeBad | ForEach-Object { $_.Endpoint }) -join ', ')" }
        if ($errRange) { $ev += 'Logs/BITS contain Range/HTTP-support failure codes (0x80200013 / 0x80200014).' }
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-CDN-BLOCK' -Title 'Proxy Stripping HTTP Range Headers / Blocking CDN Downloads' `
            -Severity 'Critical' -Confidence $(if ($rangeBad.Count -gt 0) { 95 } else { 82 }) -Category 'Proxy/CDN' `
            -Explanation 'BITS requires HTTP/1.1 byte-range (206 Partial Content) support to download update payloads. The proxy or security appliance is stripping Range headers or rewriting responses to HTTP 200.' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80200013', '0x80200014', '0x80200011', '0x80246002')) `
            -RequiresExternalTeam $true `
            -ExternalTeamAction 'Disable response buffering/AV-rewriting and preserve HTTP Range / 206 Partial Content headers for *.windowsupdate.com and *.delivery.mp.microsoft.com.'))
        & $markCovered @('0x80200013', '0x80200014', '0x80200011', '0x80246002')
    }

    # 4. RC-PROXY-MISMATCH: WinHTTP vs WinINET mismatch
    if ($prx -and $prx.MismatchCuVsWinHttp) {
        $whDesc = if ($prx.WinHttpProxy) { $prx.WinHttpProxy } else { 'DIRECT' }
        $cuDesc = if ($prx.CurrentUserEnabled -and $prx.CurrentUserProxy) { $prx.CurrentUserProxy } else { 'DIRECT' }
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-MISMATCH' -Title 'WinHTTP vs WinINET Proxy Configuration Mismatch' `
            -Severity 'High' -Confidence 88 -Category 'Proxy' `
            -Explanation 'Interactive browser settings (WinINET) do not match the system WinHTTP proxy used by Windows Update. Aligning WinHTTP to the required proxy (or corporate standard) typically resolves silent scan/download failures.' `
            -Evidence @("WinHTTP proxy: $whDesc", "CurrentUser WinINET proxy: $cuDesc") `
            -RemediationIds @('REM-WINHTTP-IMPORT', 'REM-WINHTTP-SET')))
    }

    # 5. RC-PROXY-BYPASS-WSUS: WSUS server missing from WinHTTP bypass list
    if ($prx -and $prx.WsusMissingFromBypass -and $pol) {
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-BYPASS-WSUS' -Title 'Internal WSUS Server Missing from WinHTTP Bypass List' `
            -Severity 'High' -Confidence 92 -Category 'Proxy/WSUS' `
            -Explanation 'The WinHTTP proxy bypass list does not exclude the configured internal WSUS server, causing WSUS traffic to detour through the corporate proxy.' `
            -Evidence @("WSUS host: $($pol.WsusHost)", "WinHTTP proxy: $($prx.WinHttpProxy)", "Current bypass: $(if ($prx.WinHttpBypass) { $prx.WinHttpBypass } else { '<empty>' })") `
            -RemediationIds @('REM-WINHTTP-BYPASS-WSUS')))
    }

    # 6. RC-PROXY-PAC-FAIL: PAC unreachable or WPAD DNS failure
    if ($prx -and (($prx.PacUrl -and $prx.PacReachable -eq $false) -or ($prx.WpadEnabled -and $prx.WpadDnsOk -eq $false))) {
        $ev = @()
        if ($prx.PacUrl -and $prx.PacReachable -eq $false) { $ev += "PAC script unreachable: $($prx.PacUrl) ($($prx.PacError))" }
        if ($prx.WpadEnabled -and $prx.WpadDnsOk -eq $false) { $ev += 'WPAD AutoDetect enabled but "wpad" failed to resolve in DNS.' }
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-PAC-FAIL' -Title 'PAC Auto-Config or WPAD Resolution Failure' `
            -Severity 'High' -Confidence 90 -Category 'Proxy/PAC' `
            -Explanation 'Automatic proxy discovery (WPAD or PAC file) failed, leaving Windows Update without a valid route to Microsoft Update.' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80072f9a', '0x80072f92', '0x80072f94')) `
            -RemediationIds @('REM-WINHTTP-SET', 'REM-WINHTTP-RESET') -RequiresExternalTeam $true `
            -ExternalTeamAction 'Verify DNS record for wpad and ensure the PAC script URL is reachable without authentication from this server subnet.'))
        & $markCovered @('0x80072f9a', '0x80072f92', '0x80072f94')
    }

    # 7. RC-PROXY-CRL-BLOCK: CRL / OCSP blocked
    $crlBad = @($curEndpoints | Where-Object { $_.Purpose -match 'Revocation' -and $_.Status -in @('Fail', 'Critical') })
    $errCrl = Test-WUTHasErrorCode -Context $Context -Codes @('0x80072f19', '0x80092013')
    if ($crlBad.Count -gt 0 -or $errCrl) {
        $ev = @()
        if ($crlBad.Count -gt 0) { $ev += "Blocked CRL/OCSP endpoint(s): $(($crlBad | ForEach-Object { $_.Endpoint }) -join ', ')" }
        if ($errCrl) { $ev += 'Logs contain revocation check failures (0x80072f19 / 0x80092013).' }
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-CRL-BLOCK' -Title 'CRL / OCSP Certificate Revocation Endpoints Blocked' `
            -Severity 'Medium' -Confidence 80 -Category 'CRL/OCSP' `
            -Explanation 'Certificate revocation endpoints (crl.microsoft.com / ocsp.digicert.com) could not be reached, which can stall or fail TLS/signature verification.' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80072f19', '0x80092013')) `
            -RequiresExternalTeam $true `
            -ExternalTeamAction 'Allow outbound HTTP (port 80) without authentication or SSL inspection to crl.microsoft.com and ocsp.digicert.com.'))
        & $markCovered @('0x80072f19', '0x80092013')
    }

    # 8. RC-PROXY-DEAD: General unreachable MU endpoints / DNS / TCP failure
    $muDead = @($curEndpoints | Where-Object { $_.Endpoint -like 'MU*' -and $_.Purpose -notmatch 'Revocation' -and -not $_.ProxyAuthRequired -and $_.RangeSupported -ne $false -and (-not $_.DnsResolved -or -not $_.TcpConnected -or $_.HttpStatus -in @(403, 502, 503, 504)) })
    if ($muDead.Count -gt 0) {
        $ev = @($muDead | ForEach-Object { "$($_.Endpoint): $($_.ErrorDetail) [HTTP $($_.HttpStatus)]" })
        $findings.Add((New-WUTRootCause -Id 'RC-PROXY-DEAD' -Title 'Microsoft Update Endpoints Unreachable via Current Network Path' `
            -Severity 'Critical' -Confidence 91 -Category 'Proxy/Firewall' `
            -Explanation 'One or more core Microsoft Update endpoints failed DNS resolution, TCP connection, or returned proxy block/gateway errors (403/502/503/504).' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80072ee2', '0x80072ee7', '0x80072efd', '0x8024402c', '0x80244017', '0x80244020', '0x80244021', '0x80244022')) `
            -RemediationIds @('REM-WINHTTP-SET', 'REM-WINHTTP-RESET') -RequiresExternalTeam $true `
            -ExternalTeamAction 'Verify proxy service availability, DNS egress, and firewall allow-list for required Windows Update endpoints on TCP 80/443.'))
        & $markCovered @('0x80072ee2', '0x80072ee7', '0x80072efd', '0x8024402c', '0x80244017', '0x80244020', '0x80244021', '0x80244022')
    }

    # 9. RC-WSUS-UNREACHABLE: WSUS endpoint failing (500/503/timeout/connection refused)
    $wsusBad = @($curEndpoints | Where-Object { $_.Endpoint -like 'WSUS*' -and -not $_.ProxyAuthRequired -and $_.Status -in @('Fail', 'Critical') })
    if ($wsusBad.Count -gt 0 -or (Test-WUTHasErrorCode -Context $Context -Codes @('0x8024401e', '0x8024401f', '0x80244004', '0x80244007'))) {
        $ev = @($wsusBad | ForEach-Object { "$($_.Endpoint): HTTP $($_.HttpStatus) $($_.ErrorDetail)" })
        if ($ev.Count -eq 0) { $ev += 'Logs contain WSUS SOAP/HTTP 5xx errors (0x8024401e / 0x8024401f / 0x80244007).' }
        $findings.Add((New-WUTRootCause -Id 'RC-WSUS-UNREACHABLE' -Title 'WSUS Server Unreachable or Returning Server Errors' `
            -Severity 'Critical' -Confidence 93 -Category 'WSUS' `
            -Explanation 'The configured WSUS server failed reachability probes or returned HTTP 5xx/SOAP errors (often IIS WsusPool stopped/memory-exhausted, firewall block, or wrong bypass rule).' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x8024401e', '0x8024401f', '0x80244004', '0x80244007')) `
            -RequiresExternalTeam $true `
            -ExternalTeamAction 'Check firewall connectivity to WSUS port (8530/8531) and verify IIS WsusPool health & memory limits on the WSUS server.'))
        & $markCovered @('0x8024401e', '0x8024401f', '0x80244004', '0x80244007')
    }

    # 10. RC-WSUS-DUALSCAN-CONFLICT
    if ($pol -and $pol.DualScanConflict) {
        $findings.Add((New-WUTRootCause -Id 'RC-WSUS-DUALSCAN-CONFLICT' -Title 'Conflicting WSUS & Dual-Scan / Update Source Policy' `
            -Severity 'High' -Confidence 90 -Category 'Policy/WSUS' `
            -Explanation 'Group Policy mixes WSUS settings with Windows Update deferral/source policies (or UseWUServer=0 with WUServer set), causing unpredictable Dual-Scan routing against Microsoft Update.' `
            -Evidence @(
                "Detected mode: $($pol.DetectedMode)",
                "UseWUServer=$($pol.UseWUServer), WUServer=$($pol.WUServer), DisableDualScan=$($pol.DisableDualScan), DeferQuality=$($pol.DeferQualityUpdates), DoNotConnectInternet=$($pol.DoNotConnectInternet)"
            ) -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x8024500c'))))
        & $markCovered @('0x8024500c')
    }

    # 11. RC-POLICY-DISABLED
    if ($pol -and $pol.DisableWUAccess -eq 1) {
        $findings.Add((New-WUTRootCause -Id 'RC-POLICY-DISABLED' -Title 'Windows Update Disabled by Group Policy' `
            -Severity 'Critical' -Confidence 99 -Category 'Policy' `
            -Explanation 'DisableWindowsUpdateAccess=1 is set in HKLM policy, preventing standard Windows Update operations.' `
            -Evidence @('HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\DisableWindowsUpdateAccess = 1') `
            -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x8024002e'))))
        & $markCovered @('0x8024002e')
    }

    # 12. RC-LEGACY-TLS12: Server 2012 R2 / 2016 missing TLS 1.2 WinHTTP / Schannel
    if ($sys -and ($sys.IsServer2012R2 -or $sys.IsServer2016) -and (-not $sys.Tls12WinHttp64Ok -or -not $sys.Tls12WinHttp32Ok -or -not $sys.Tls12SchannelOk -or -not $sys.DotNetStrongCrypto)) {
        $ev = @()
        if (-not $sys.Tls12SchannelOk) { $ev += 'Schannel TLS 1.2 Client missing/disabled.' }
        if (-not $sys.Tls12WinHttp64Ok) { $ev += 'WinHTTP 64-bit DefaultSecureProtocols missing 0x800 (TLS 1.2).' }
        if (-not $sys.Tls12WinHttp32Ok) { $ev += 'WinHTTP WOW6432 DefaultSecureProtocols missing 0x800 (TLS 1.2).' }
        if (-not $sys.DotNetStrongCrypto) { $ev += '.NET Framework SchUseStrongCrypto not enabled.' }
        $findings.Add((New-WUTRootCause -Id 'RC-LEGACY-TLS12' -Title 'TLS 1.2 Not Fully Enabled for Legacy OS (2012 R2 / 2016)' `
            -Severity 'Critical' -Confidence 96 -Category 'TLS/SSL' `
            -Explanation 'Microsoft Update endpoints require TLS 1.2. Missing WinHTTP DefaultSecureProtocols (0x800), Schannel TLS 1.2, or .NET SchUseStrongCrypto causes secure-channel handshake failures (0x80072f7d).' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80072f7d', '0x80072f89')) `
            -RemediationIds @('REM-TLS12-ENABLE')))
        & $markCovered @('0x80072f7d', '0x80072f89')
    }

    # 13. RC-LEGACY-SHA2: Server 2012 R2 missing KB4474419 / KB4490628
    if ($sys -and $sys.IsServer2012R2 -and (-not $sys.Sha2Kb4474419 -or -not $sys.Sha2Kb4490628)) {
        $missing = @()
        if (-not $sys.Sha2Kb4474419) { $missing += 'KB4474419' }
        if (-not $sys.Sha2Kb4490628) { $missing += 'KB4490628' }
        $findings.Add((New-WUTRootCause -Id 'RC-LEGACY-SHA2' -Title 'Server 2012 R2 Missing SHA-2 Signing Prerequisites' `
            -Severity 'Critical' -Confidence 97 -Category 'Crypto/SHA2' `
            -Explanation 'Windows Server 2012 R2 requires KB4474419 (SHA-2 code signing) and KB4490628 (SSU) to verify and install modern Microsoft updates.' `
            -Evidence @("Missing KB(s): $($missing -join ', ')") `
            -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x800b0100'))))
        & $markCovered @('0x800b0100')
    }

    # 14. RC-CLOCK-SKEW
    if ($sys -and $sys.ClockSkewSeconds -gt 300) {
        $findings.Add((New-WUTRootCause -Id 'RC-CLOCK-SKEW' -Title 'Severe System Clock Skew (>5 Minutes)' `
            -Severity 'Critical' -Confidence 95 -Category 'System/Time' `
            -Explanation 'Clock skew beyond 5 minutes breaks TLS certificate date validation (0x80072f8f), Kerberos auth, and WSUS token verification.' `
            -Evidence @("Measured offset: $([math]::Round($sys.ClockSkewSeconds, 1))s (Source: $($sys.TimeSource))") `
            -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80072f8f', '0x800b0101')) `
            -RemediationIds @('REM-TIME-RESYNC')))
        & $markCovered @('0x80072f8f', '0x800b0101')
    }

    # 15. RC-SERVICES-BROKEN
    if ($svc -and ($svc.Disabled.Count -gt 0 -or $svc.Hung.Count -gt 0 -or $svc.SddlWarnings.Count -gt 0)) {
        $ev = @()
        if ($svc.Disabled.Count -gt 0) { $ev += "Disabled services: $($svc.Disabled -join ', ')" }
        if ($svc.Hung.Count -gt 0) { $ev += "Hung services: $($svc.Hung -join ', ')" }
        if ($svc.SddlWarnings.Count -gt 0) { $ev += ($svc.SddlWarnings -join ' ') }
        $rems = @('REM-SVC-REPAIR')
        if ($svc.SddlWarnings.Count -gt 0) { $rems += 'REM-WUA-RESET-SDDL' }
        $findings.Add((New-WUTRootCause -Id 'RC-SERVICES-BROKEN' -Title 'Core Windows Update Services Disabled, Hung, or Restricted' `
            -Severity 'Critical' -Confidence 94 -Category 'Services' `
            -Explanation 'One or more required Windows Update services cannot run due to Disabled start mode, hung pending state, or abnormal SDDL permissions.' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80070422', '0x8007041d', '0x80070005')) `
            -RemediationIds $rems))
        & $markCovered @('0x80070422', '0x8007041d')
    }

    # 16. RC-BITS-STUCK
    if ($svc -and $svc.BitsErrorJobs.Count -gt 0) {
        $findings.Add((New-WUTRootCause -Id 'RC-BITS-STUCK' -Title 'Stuck or Errored BITS Transfer Jobs Blocking Downloads' `
            -Severity 'High' -Confidence 86 -Category 'BITS' `
            -Explanation 'BITS contains failed/transient-error jobs that can stall new Windows Update downloads.' `
            -Evidence @("Error/TransientError BITS job count: $($svc.BitsErrorJobs.Count)") `
            -RemediationIds @('REM-BITS-CLEAR')))
    }

    # 17. RC-STORAGE-DISK-WINRE
    if ($str -and ($str.SystemDriveFreeGB -ge 0 -and $str.SystemDriveFreeGB -lt 2 -or $str.WinRELow)) {
        $ev = @()
        if ($str.SystemDriveFreeGB -ge 0 -and $str.SystemDriveFreeGB -lt 2) { $ev += "System drive free space: $($str.SystemDriveFreeGB) GB (<2 GB)." }
        if ($str.WinRELow -and $str.WinREInfo) { $ev += "$($str.WinREInfo.Label) free space: $($str.WinREInfo.FreeMB) MB (<250 MB — triggers KB5034439 / 0x80070643 / 0x800f0922)." }
        $findings.Add((New-WUTRootCause -Id 'RC-STORAGE-DISK-WINRE' -Title 'Insufficient Disk or WinRE Recovery Partition Space' `
            -Severity 'Critical' -Confidence 95 -Category 'Storage/WinRE' `
            -Explanation 'Low system drive or WinRE/System Reserved partition space prevents staging or updating recovery/cumulative packages.' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80070070', '0x80070643', '0x800f0922'))))
        & $markCovered @('0x80070070', '0x80070643', '0x800f0922')
    }

    # 18. RC-CBS-CORRUPTION
    $errCbs = Test-WUTHasErrorCode -Context $Context -Codes @('0x800f0816', '0x800f081f', '0x800f0831', '0x800f0988', '0x80073701', '0x80073712')
    if (($str -and $str.DismCorrupt) -or $errCbs) {
        $ev = @()
        if ($str -and $str.DismCorrupt) { $ev += 'DISM detected repairable/corrupt WinSxS component store.' }
        if ($logs -and $logs.CbsErrorCount -gt 0) { $ev += "CBS.log contains $($logs.CbsErrorCount) servicing error line(s)." }
        $findings.Add((New-WUTRootCause -Id 'RC-CBS-CORRUPTION' -Title 'Windows Component Store (WinSxS / CBS) Corruption' `
            -Severity 'Critical' -Confidence $(if ($str -and $str.DismCorrupt) { 96 } else { 88 }) -Category 'Servicing/CBS' `
            -Explanation 'Missing manifests, staging failures, or corrupt component store entries prevent cumulative updates from installing cleanly.' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x800f0816', '0x800f081f', '0x800f0831', '0x800f0988', '0x80073701', '0x80073712')) `
            -RemediationIds @('REM-DISM-RESTORE', 'REM-SFC-SCAN')))
        & $markCovered @('0x800f0816', '0x800f081f', '0x800f0831', '0x800f0988', '0x80073701', '0x80073712')
    }

    # 19. RC-PENDING-REBOOT
    if ($str -and $str.PendingReboot) {
        $findings.Add((New-WUTRootCause -Id 'RC-PENDING-REBOOT' -Title 'Pending System Reboot Blocking Servicing' `
            -Severity 'Medium' -Confidence 84 -Category 'Reboot' `
            -Explanation 'Windows has pending servicing or file rename operations that must complete with a reboot before installing new updates.' `
            -Evidence @("Indicators: $($str.PendingRebootReasons -join ', ')") `
            -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80070bc9', '0x80242014'))))
        & $markCovered @('0x80070bc9', '0x80242014')
    }

    # 20. RC-WUCACHE-CORRUPT
    $wuaHung = ($logs -and $logs.PSObject.Properties['WuaTimedOut'] -and $logs.WuaTimedOut)
    if (($str -and $str.SoftwareDistGB -gt 5) -or $wuaHung -or (Test-WUTHasErrorCode -Context $Context -Codes @('0x80248007', '0x80248014', '0x8024800c', '0x80070002', '0x8024200d'))) {
        $ev = @()
        if ($str -and $str.SoftwareDistGB -gt 5) { $ev += "SoftwareDistribution cache is $($str.SoftwareDistGB) GB." }
        if ($wuaHung) { $ev += "WUA COM History worker timed out (last stage: $($logs.WuaLastStage))." }
        if (Test-WUTHasErrorCode -Context $Context -Codes @('0x80248007', '0x80248014', '0x8024800c', '0x80070002')) { $ev += 'Logs contain DataStore/download cache corruption codes.' }
        $findings.Add((New-WUTRootCause -Id 'RC-WUCACHE-CORRUPT' -Title 'Bloated, Hung, or Corrupted Windows Update Cache (SoftwareDistribution)' `
            -Severity 'High' -Confidence $(if ($wuaHung) { 88 } else { 80 }) -Category 'Cache' `
            -Explanation 'Corrupted DataStore.edb or staged download files are causing WUA hangs or scan/install failures. Resetting SoftwareDistribution and catroot2 rebuilds a clean cache.' `
            -Evidence $ev -ErrorCodes @(Get-WUTDecodedSubset -Context $Context -Codes @('0x80248007', '0x80248014', '0x8024800c', '0x80070002', '0x8024200d')) `
            -RemediationIds @('REM-WUCACHE-RESET')))
        & $markCovered @('0x80248007', '0x80248014', '0x8024800c', '0x80070002', '0x8024200d')
    }

    # 21. RC-BASELINE-DRIFT
    $allDrifts = @()
    if ($prx -and $prx.BaselineDrift) { $allDrifts += @($prx.BaselineDrift) }
    if ($pol -and $pol.BaselineDrift) { $allDrifts += @($pol.BaselineDrift) }
    if ($allDrifts.Count -gt 0) {
        $findings.Add((New-WUTRootCause -Id 'RC-BASELINE-DRIFT' -Title 'Configuration Drift from Company Baseline' `
            -Severity 'Medium' -Confidence 90 -Category 'Baseline' `
            -Explanation 'Local proxy or WSUS/policy settings deviate from the provided baseline JSON configuration.' `
            -Evidence $allDrifts -RemediationIds @('REM-WINHTTP-SET')))
    }

    # Fallback: RC-UNCLASSIFIED-ERROR for uncovered HRESULTs
    if ($logs -and $logs.DecodedErrors.Count -gt 0) {
        $uncovered = @($logs.DecodedErrors | Where-Object { -not $coveredCodes.ContainsKey($_.Code) -and $_.Severity -in @('Critical', 'High') })
        if ($uncovered.Count -gt 0) {
            $findings.Add((New-WUTRootCause -Id 'RC-UNCLASSIFIED-ERROR' -Title 'Additional Windows Update Errors Found in Logs' `
                -Severity 'Medium' -Confidence 65 -Category 'Logs/History' `
                -Explanation 'The following high/critical error codes appeared in logs without matching a more specific network/system rule.' `
                -Evidence @($uncovered | Select-Object -First 8 | ForEach-Object { "$($_.Code) ($($_.Symbol), x$($_.Count)): $($_.Description)" }) `
                -ErrorCodes @($uncovered | Select-Object -First 8)))
        }
    }

    # Rank root causes by Severity weight then Confidence descending
    $sevRank = @{ 'Critical' = 4; 'High' = 3; 'Medium' = 2; 'Low' = 1 }
    $ranked = @($findings.ToArray() | Sort-Object @{ Expression = { $sevRank[$_.Severity] }; Descending = $true }, @{ Expression = { $_.Confidence }; Descending = $true })
    $Context.RootCauses.Clear()
    foreach ($rc in $ranked) { $Context.RootCauses.Add($rc) }

    # Compute overall status & canonical exit code (0=Healthy, 1=Warnings, 2=Critical/Blocking)
    $hasCritical = ($ranked | Where-Object { $_.Severity -eq 'Critical' }).Count -gt 0 -or ($Context.Checks | Where-Object { $_.Status -eq 'Critical' }).Count -gt 0
    $hasFail = ($ranked | Where-Object { $_.Severity -eq 'High' }).Count -gt 0 -or ($Context.Checks | Where-Object { $_.Status -eq 'Fail' }).Count -gt 0
    $hasWarn = ($ranked | Where-Object { $_.Severity -eq 'Medium' -or $_.Severity -eq 'Low' }).Count -gt 0 -or ($Context.Checks | Where-Object { $_.Status -eq 'Warning' }).Count -gt 0

    if ($hasCritical -or $hasFail) {
        $Context.OverallStatus = 'Unhealthy'
        $Context.ExitCode = 2
    } elseif ($hasWarn) {
        $Context.OverallStatus = 'Degraded'
        $Context.ExitCode = 1
    } else {
        $Context.OverallStatus = 'Healthy'
        $Context.ExitCode = 0
    }

    # Build structured Network Team Escalation Brief object whenever external team action is required
    $extFindings = @($ranked | Where-Object { $_.RequiresExternalTeam })
    if ($extFindings.Count -gt 0) {
        $blockedEndpoints = @($curEndpoints | Where-Object { $_.Status -in @('Fail', 'Critical') } | ForEach-Object {
            [PSCustomObject]@{
                Endpoint   = $_.Endpoint
                Url        = $_.Url
                ProxyUsed  = $_.ProxyUsed
                HttpStatus = $_.HttpStatus
                TlsIssuer  = $_.CertIssuer
                SslVendor  = $_.SslInspectionVendor
                RangeOk    = $_.RangeSupported
                Error      = $_.ErrorDetail
            }
        })
        $requiredUrls = @(
            'https://fe2.update.microsoft.com (TCP 443)',
            'https://fe3cr.delivery.mp.microsoft.com (TCP 443)',
            'https://sls.update.microsoft.com (TCP 443)',
            'http://ctldl.windowsupdate.com (TCP 80 - HTTP 206 Range required)',
            'https://dl.delivery.mp.microsoft.com (TCP 443)',
            'http://crl.microsoft.com (TCP 80 - CRL)',
            'http://ocsp.digicert.com (TCP 80 - OCSP)'
        )
        if ($pol -and -not [string]::IsNullOrEmpty($pol.WUServer)) {
            $requiredUrls += "$($pol.WUServer) (Internal WSUS - bypass proxy)"
        }
        $sysDelta = @()
        if ($sysEndpoints.Count -gt 0) {
            $sysBadCount = @($sysEndpoints | Where-Object { $_.Status -in @('Fail', 'Critical') }).Count
            $sys407Count = @($sysEndpoints | Where-Object { $_.ProxyAuthRequired -or $_.HttpStatus -eq 407 }).Count
            $sysDelta += "NT AUTHORITY\SYSTEM probe: $sysBadCount/$($sysEndpoints.Count) failed ($sys407Count hit HTTP 407)."
        }
        $abEvidence = @()
        if ($Context.ABSummary -and $Context.ABSummary.Count -gt 0) {
            foreach ($ab in $Context.ABSummary) {
                $abEvidence += $ab.Summary
            }
        }
        $Context.NetworkEscalation = [PSCustomObject]@{
            Required          = $true
            Hostname          = $Context.Hostname
            Domain            = $Context.Domain
            GeneratedAtUtc    = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            UpdateMode        = $Context.DetectedMode
            WinHttpProxy      = if ($prx) { $prx.WinHttpProxy } else { '' }
            WinHttpBypass     = if ($prx) { $prx.WinHttpBypass } else { '' }
            Summary           = "External network/proxy/firewall or WSUS server action required for $($extFindings.Count) finding(s)."
            Findings          = @($extFindings | ForEach-Object {
                [PSCustomObject]@{
                    Id                 = $_.Id
                    Title              = $_.Title
                    Severity           = $_.Severity
                    ExternalTeamAction = $_.ExternalTeamAction
                    Evidence           = $_.Evidence
                }
            })
            BlockedEndpoints  = $blockedEndpoints
            ABComparisons     = $abEvidence
            SystemDelta       = $sysDelta
            RequiredAllowList = $requiredUrls
        }
    } else {
        $Context.NetworkEscalation = $null
    }
}
