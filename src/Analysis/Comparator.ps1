# WU-T Working vs. Target Server Differential Comparison Engine

function Get-WUTPropValue {
    param(
        [object]$Obj,
        [string]$Name,
        [object]$Default = $null
    )
    if ($null -eq $Obj) { return $Default }
    if ($Obj -is [System.Collections.IDictionary]) {
        if ($Obj.Contains($Name)) { return $Obj[$Name] }
        return $Default
    }
    $prop = $Obj.PSObject.Properties[$Name]
    if ($null -ne $prop) { return $prop.Value }
    return $Default
}

function Format-WUTCompareValue {
    param([object]$Value)
    if ($null -eq $Value) { return '<unset>' }
    if ($Value -is [bool]) { return $(if ($Value) { 'True' } else { 'False' }) }
    if ($Value -is [System.Collections.IEnumerable] -and -not ($Value -is [string])) {
        $items = @($Value)
        if ($items.Count -eq 0) { return '<none>' }
        return ($items -join '; ')
    }
    $s = [string]$Value
    if ([string]::IsNullOrWhiteSpace($s)) { return '<unset>' }
    return $s.Trim()
}

function Invoke-WUTServerComparison {
    param([Parameter(Mandatory = $true)][object]$Context)

    $comparePath = $Context.Options.CompareWith
    if ([string]::IsNullOrWhiteSpace($comparePath)) { return }

    if (-not (Test-Path -LiteralPath $comparePath -PathType Leaf)) {
        throw "Comparison report file not found: $comparePath"
    }

    try {
        $rawJson = Get-Content -LiteralPath $comparePath -Raw -Encoding UTF8
        $working = $rawJson | ConvertFrom-Json
    } catch {
        throw "Failed to parse working server report JSON '$comparePath': $($_.Exception.Message)"
    }

    if ($null -eq $working -or [string]::IsNullOrEmpty([string](Get-WUTPropValue -Obj $working -Name 'Hostname'))) {
        throw "Comparison file '$comparePath' does not appear to be a valid WU-T report.json (missing Hostname)."
    }

    $workingHost = [string](Get-WUTPropValue -Obj $working -Name 'Hostname' -Default 'WorkingServer')
    $workingMode = [string](Get-WUTPropValue -Obj $working -Name 'DetectedMode' -Default 'Unknown')
    $workingStatus = [string](Get-WUTPropValue -Obj $working -Name 'OverallStatus' -Default 'Unknown')
    $workingGenAt = [string](Get-WUTPropValue -Obj $working -Name 'StartedAtUtc' -Default '')

    $diffs = New-Object System.Collections.Generic.List[object]
    $endpointDeltas = New-Object System.Collections.Generic.List[object]
    $checkDeltas = New-Object System.Collections.Generic.List[object]

    $addDiff = {
        param([string]$Cat, [string]$Item, [object]$WVal, [object]$CVal, [string]$Impact, [string]$Note = '')
        $ws = Format-WUTCompareValue -Value $WVal
        $cs = Format-WUTCompareValue -Value $CVal
        if ($ws -ne $cs) {
            $diffs.Add([PSCustomObject]@{
                Category      = $Cat
                Item          = $Item
                WorkingServer = $ws
                CurrentServer = $cs
                Impact        = $Impact
                Note          = $Note
            })
        }
    }

    # 1. System / OS / TLS
    $wOS = Get-WUTPropValue -Obj $working -Name 'OSInfo'
    $cOS = $Context.OSInfo
    & $addDiff 'System/TLS' 'OS Caption' (Get-WUTPropValue $wOS 'Caption') (Get-WUTPropValue $cOS 'Caption') 'Info' 'OS version difference'
    & $addDiff 'System/TLS' 'OS BuildNumber' (Get-WUTPropValue $wOS 'BuildNumber') (Get-WUTPropValue $cOS 'BuildNumber') 'Info' 'Build difference'

    $wSys = Get-WUTPropValue -Obj $working -Name 'SystemState'
    $cSys = $Context.SystemState
    & $addDiff 'System/TLS' 'TLS 1.2 Schannel' (Get-WUTPropValue $wSys 'Tls12SchannelOk') (Get-WUTPropValue $cSys 'Tls12SchannelOk') 'Critical' 'TLS 1.2 Schannel client state differs'
    & $addDiff 'System/TLS' 'TLS 1.2 WinHTTP (x64)' (Get-WUTPropValue $wSys 'Tls12WinHttp64Ok') (Get-WUTPropValue $cSys 'Tls12WinHttp64Ok') 'Critical' 'WinHTTP 64-bit DefaultSecureProtocols differs'
    & $addDiff 'System/TLS' 'TLS 1.2 WinHTTP (x86)' (Get-WUTPropValue $wSys 'Tls12WinHttp32Ok') (Get-WUTPropValue $cSys 'Tls12WinHttp32Ok') 'High' 'WinHTTP 32-bit DefaultSecureProtocols differs'
    & $addDiff 'System/TLS' '.NET StrongCrypto' (Get-WUTPropValue $wSys 'DotNetStrongCrypto') (Get-WUTPropValue $cSys 'DotNetStrongCrypto') 'Medium' '.NET SchUseStrongCrypto differs'
    & $addDiff 'System/TLS' 'SHA-2 KB4474419' (Get-WUTPropValue $wSys 'Sha2Kb4474419') (Get-WUTPropValue $cSys 'Sha2Kb4474419') 'High' 'SHA-2 code-signing support differs'
    & $addDiff 'System/TLS' 'SHA-2 KB4490628' (Get-WUTPropValue $wSys 'Sha2Kb4490628') (Get-WUTPropValue $cSys 'Sha2Kb4490628') 'High' 'Servicing stack SHA-2 support differs'

    $wSkew = Get-WUTPropValue $wSys 'ClockSkewSeconds'
    $cSkew = Get-WUTPropValue $cSys 'ClockSkewSeconds'
    if ($null -ne $wSkew -and $null -ne $cSkew) {
        $skewDelta = [math]::Abs([double]$cSkew - [double]$wSkew)
        if ($skewDelta -gt 300 -or ([math]::Abs([double]$cSkew) -gt 300 -and [math]::Abs([double]$wSkew) -le 300)) {
            & $addDiff 'System/TLS' 'Clock Skew (seconds)' $wSkew $cSkew 'High' 'Clock skew exceeds 5 minutes relative to working server'
        }
    }

    # 2. Policy / WSUS
    & $addDiff 'Policy/WSUS' 'Detected Update Mode' $workingMode $Context.DetectedMode 'Critical' 'Servers are using different update architectures'
    $wPol = Get-WUTPropValue -Obj $working -Name 'PolicyState'
    $cPol = $Context.PolicyState
    & $addDiff 'Policy/WSUS' 'UseWUServer' (Get-WUTPropValue $wPol 'UseWUServer') (Get-WUTPropValue $cPol 'UseWUServer') 'Critical' 'WSUS client toggle differs'
    & $addDiff 'Policy/WSUS' 'WUServer' (Get-WUTPropValue $wPol 'WUServer') (Get-WUTPropValue $cPol 'WUServer') 'Critical' 'WSUS server URL differs'
    & $addDiff 'Policy/WSUS' 'WUStatusServer' (Get-WUTPropValue $wPol 'WUStatusServer') (Get-WUTPropValue $cPol 'WUStatusServer') 'High' 'WSUS status server URL differs'
    & $addDiff 'Policy/WSUS' 'DisableWindowsUpdateAccess' (Get-WUTPropValue $wPol 'DisableWUAccess') (Get-WUTPropValue $cPol 'DisableWUAccess') 'Critical' 'WU access policy differs'
    & $addDiff 'Policy/WSUS' 'DoNotConnectToWindowsUpdateInternetLocations' (Get-WUTPropValue $wPol 'DoNotConnectInternet') (Get-WUTPropValue $cPol 'DoNotConnectInternet') 'High' 'Internet WU location policy differs'
    & $addDiff 'Policy/WSUS' 'DisableDualScan' (Get-WUTPropValue $wPol 'DisableDualScan') (Get-WUTPropValue $cPol 'DisableDualScan') 'Medium' 'Dual Scan policy differs'
    & $addDiff 'Policy/WSUS' 'SetProxyBehaviorForUpdateDetection' (Get-WUTPropValue $wPol 'ProxyBehavior') (Get-WUTPropValue $cPol 'ProxyBehavior') 'High' 'WU proxy fallback policy differs'
    & $addDiff 'Policy/WSUS' 'Delivery Optimization (DODownloadMode)' (Get-WUTPropValue $wPol 'DODownloadMode') (Get-WUTPropValue $cPol 'DODownloadMode') 'Medium' 'Delivery Optimization mode differs'

    # 3. Proxy Stack
    $wPrx = Get-WUTPropValue -Obj $working -Name 'ProxyState'
    $cPrx = $Context.ProxyState
    & $addDiff 'Proxy' 'WinHTTP Access Type' (Get-WUTPropValue $wPrx 'WinHttpAccess') (Get-WUTPropValue $cPrx 'WinHttpAccess') 'Critical' 'Machine-wide WinHTTP proxy access differs'
    & $addDiff 'Proxy' 'WinHTTP Proxy Server' (Get-WUTPropValue $wPrx 'WinHttpProxy') (Get-WUTPropValue $cPrx 'WinHttpProxy') 'Critical' 'Machine-wide WinHTTP proxy server differs'
    & $addDiff 'Proxy' 'WinHTTP Bypass List' (Get-WUTPropValue $wPrx 'WinHttpBypass') (Get-WUTPropValue $cPrx 'WinHttpBypass') 'High' 'WinHTTP proxy bypass list differs'
    & $addDiff 'Proxy' 'WinHTTP AutoConfig (PAC)' (Get-WUTPropValue $wPrx 'WinHttpAutoConfig') (Get-WUTPropValue $cPrx 'WinHttpAutoConfig') 'High' 'PAC/AutoConfig URL differs'
    & $addDiff 'Proxy' 'WinHTTP AutoDetect (WPAD)' (Get-WUTPropValue $wPrx 'WinHttpAutoDetect') (Get-WUTPropValue $cPrx 'WinHttpAutoDetect') 'Medium' 'WPAD AutoDetect differs'
    & $addDiff 'Proxy' 'CurrentUser WinINET Proxy' (Get-WUTPropValue $wPrx 'CurrentUserProxy') (Get-WUTPropValue $cPrx 'CurrentUserProxy') 'Medium' 'User WinINET proxy differs'
    & $addDiff 'Proxy' 'SYSTEM WinINET Proxy' (Get-WUTPropValue $wPrx 'SystemProxy') (Get-WUTPropValue $cPrx 'SystemProxy') 'High' 'NT AUTHORITY\SYSTEM WinINET proxy differs'
    & $addDiff 'Proxy' 'ProxySettingsPerUser' (Get-WUTPropValue $wPrx 'ProxySettingsPerUser') (Get-WUTPropValue $cPrx 'ProxySettingsPerUser') 'Medium' 'Per-user vs per-machine proxy policy differs'

    # 4. Endpoint & TLS Matrix (Current profile)
    $wEps = @(Get-WUTPropValue -Obj $working -Name 'EndpointResults' -Default @() | Where-Object { (Get-WUTPropValue $_ 'Profile') -eq 'Current' })
    $cEps = @($Context.EndpointResults | Where-Object { $_.Profile -eq 'Current' })
    $wEpMap = @{}
    foreach ($ep in $wEps) {
        $name = [string](Get-WUTPropValue $ep 'Endpoint')
        if (-not [string]::IsNullOrEmpty($name) -and -not $wEpMap.ContainsKey($name)) {
            $wEpMap[$name] = $ep
        }
    }
    foreach ($cEp in $cEps) {
        $name = [string]$cEp.Endpoint
        if (-not $wEpMap.ContainsKey($name)) { continue }
        $wEp = $wEpMap[$name]
        $wSt = [string](Get-WUTPropValue $wEp 'Status' -Default '')
        $cSt = [string]$cEp.Status
        $wHttp = Get-WUTPropValue $wEp 'HttpStatus' -Default 0
        $cHttp = $cEp.HttpStatus
        $wSsl = [bool](Get-WUTPropValue $wEp 'SslInspectionDetected' -Default $false)
        $cSsl = [bool]$cEp.SslInspectionDetected
        $wRange = Get-WUTPropValue $wEp 'RangeSupported'
        $cRange = $cEp.RangeSupported
        $wCert = Get-WUTPropValue $wEp 'CertValid'
        $cCert = $cEp.CertValid

        $statusDiff = ($wSt -ne $cSt)
        $sslDiff = ($wSsl -ne $cSsl)
        $rangeDiff = ($null -ne $wRange -and $null -ne $cRange -and ([bool]$wRange -ne [bool]$cRange))
        $certDiff = ($null -ne $wCert -and $null -ne $cCert -and ([bool]$wCert -ne [bool]$cCert))
        $httpDiff = ($wHttp -ne $cHttp -and ($statusDiff -or $cHttp -in @(403, 407, 502, 503, 504)))

        if ($statusDiff -or $sslDiff -or $rangeDiff -or $certDiff -or $httpDiff) {
            $impact = if ($wSt -eq 'Pass' -and $cSt -in @('Fail', 'Critical')) { 'Critical' }
                elseif ($sslDiff -or $certDiff -or $rangeDiff) { 'High' }
                else { 'Medium' }
            $wDesc = "$wSt (HTTP $wHttp$(if ($wSsl) { ', MITM' } else { '' }))"
            $cDesc = "$cSt (HTTP $cHttp$(if ($cSsl) { ', MITM' } else { '' })$(if (-not [string]::IsNullOrEmpty($cEp.Error)) { " - $($cEp.Error)" } else { '' }))"
            $endpointDeltas.Add([PSCustomObject]@{
                Endpoint       = $name
                Url            = $cEp.Url
                WorkingStatus  = $wSt
                WorkingHttp    = $wHttp
                WorkingSslMitm = $wSsl
                CurrentStatus  = $cSt
                CurrentHttp    = $cHttp
                CurrentSslMitm = $cSsl
                CurrentError   = $cEp.Error
                Impact         = $impact
            })
            & $addDiff 'Endpoint/TLS' "Endpoint: $name" $wDesc $cDesc $impact 'Endpoint reachability/TLS behavior differs'
        }
    }

    # 5. Services & BITS
    $wSvcState = Get-WUTPropValue -Obj $working -Name 'ServicesState'
    $cSvcState = $Context.ServicesState
    $wSvcMap = @{}
    foreach ($s in @(Get-WUTPropValue $wSvcState 'Services' -Default @())) {
        $sn = ([string](Get-WUTPropValue $s 'Name')).ToLowerInvariant()
        if ($sn) { $wSvcMap[$sn] = $s }
    }
    $cSvcMap = @{}
    foreach ($s in @(Get-WUTPropValue $cSvcState 'Services' -Default @())) {
        $sn = ([string](Get-WUTPropValue $s 'Name')).ToLowerInvariant()
        if ($sn) { $cSvcMap[$sn] = $s }
    }
    foreach ($coreSvc in @('wuauserv', 'bits', 'cryptsvc', 'trustedinstaller', 'usosvc', 'w32time')) {
        if ($wSvcMap.ContainsKey($coreSvc) -and $cSvcMap.ContainsKey($coreSvc)) {
            $ws = $wSvcMap[$coreSvc]
            $cs = $cSvcMap[$coreSvc]
            $wStart = [string](Get-WUTPropValue $ws 'StartType')
            $cStart = [string](Get-WUTPropValue $cs 'StartType')
            $wRun = [string](Get-WUTPropValue $ws 'Status')
            $cRun = [string](Get-WUTPropValue $cs 'Status')
            if ($wStart -ne $cStart) {
                $imp = if ($cStart -eq 'Disabled' -and $wStart -ne 'Disabled') { 'Critical' } else { 'Medium' }
                & $addDiff 'Services' "Service '$coreSvc' StartType" $wStart $cStart $imp 'Service startup mode differs'
            } elseif ($coreSvc -in @('wuauserv', 'bits', 'cryptsvc') -and $wRun -ne $cRun) {
                & $addDiff 'Services' "Service '$coreSvc' Status" $wRun $cRun 'Medium' 'Service runtime state differs'
            }
        }
    }
    $wBitsErr = [int](Get-WUTPropValue $wSvcState 'BitsErrorJobs' -Default 0)
    $cBitsErr = [int](Get-WUTPropValue $cSvcState 'BitsErrorJobs' -Default 0)
    if ($wBitsErr -ne $cBitsErr -and $cBitsErr -gt 0) {
        & $addDiff 'Services' 'Errored BITS Jobs' $wBitsErr $cBitsErr 'High' 'Current server has errored/stuck BITS jobs'
    }

    # 6. Storage & Servicing
    $wStr = Get-WUTPropValue -Obj $working -Name 'StorageState'
    $cStr = $Context.StorageState
    & $addDiff 'Storage/Servicing' 'DISM Store Corrupt' (Get-WUTPropValue $wStr 'DismCorrupt') (Get-WUTPropValue $cStr 'DismCorrupt') 'Critical' 'Component store health differs'
    & $addDiff 'Storage/Servicing' 'Pending Reboot' (Get-WUTPropValue $wStr 'PendingReboot') (Get-WUTPropValue $cStr 'PendingReboot') 'Medium' 'Pending reboot state differs'
    & $addDiff 'Storage/Servicing' 'WinRE Partition Low' (Get-WUTPropValue $wStr 'WinRELow') (Get-WUTPropValue $cStr 'WinRELow') 'High' 'WinRE free space state differs'
    & $addDiff 'Storage/Servicing' 'DataStore Reparse Point' (Get-WUTPropValue $wStr 'DatastoreReparsePoint') (Get-WUTPropValue $cStr 'DatastoreReparsePoint') 'High' 'SoftwareDistribution\DataStore reparse-point state differs'
    & $addDiff 'Storage/Servicing' 'Latest Installed KB' (Get-WUTPropValue $wStr 'LatestKB') (Get-WUTPropValue $cStr 'LatestKB') 'Info' 'Patch level difference'

    $wFree = Get-WUTPropValue $wStr 'SystemDriveFreeGB'
    $cFree = Get-WUTPropValue $cStr 'SystemDriveFreeGB'
    if ($null -ne $wFree -and $null -ne $cFree) {
        if (([double]$cFree -lt 2.0) -and ([double]$wFree -ge 2.0)) {
            & $addDiff 'Storage/Servicing' 'System Drive Free (GB)' $wFree $cFree 'Critical' 'Current server has critically low free disk space (< 2 GB)'
        }
    }

    # 7. Check-by-Check Status Delta (Regressions vs Working)
    $sevOrder = @{ 'Pass' = 0; 'Info' = 1; 'Warning' = 2; 'Fail' = 3; 'Critical' = 4 }
    $wChkMap = @{}
    foreach ($ch in @(Get-WUTPropValue -Obj $working -Name 'Checks' -Default @())) {
        $cid = [string](Get-WUTPropValue $ch 'CheckId')
        if ($cid -and -not $wChkMap.ContainsKey($cid)) { $wChkMap[$cid] = $ch }
    }
    foreach ($cChk in $Context.Checks) {
        if (-not $wChkMap.ContainsKey($cChk.CheckId)) { continue }
        $wChk = $wChkMap[$cChk.CheckId]
        $wSt = [string](Get-WUTPropValue $wChk 'Status' -Default 'Info')
        $cSt = [string]$cChk.Status
        $wRank = if ($sevOrder.ContainsKey($wSt)) { $sevOrder[$wSt] } else { 1 }
        $cRank = if ($sevOrder.ContainsKey($cSt)) { $sevOrder[$cSt] } else { 1 }
        if ($cRank -gt $wRank -and $cSt -in @('Warning', 'Fail', 'Critical')) {
            $checkDeltas.Add([PSCustomObject]@{
                CheckId        = $cChk.CheckId
                Category       = $cChk.Category
                Name           = $cChk.Name
                WorkingStatus  = $wSt
                CurrentStatus  = $cSt
                CurrentSummary = $cChk.Summary
            })
        }
    }

    $critCount = @($diffs | Where-Object { $_.Impact -in @('Critical', 'High') }).Count
    $totalDiffs = $diffs.Count
    $summaryText = if ($totalDiffs -eq 0 -and $checkDeltas.Count -eq 0) {
        "No significant configuration or connectivity differences detected against working server '$workingHost'."
    } else {
        "Detected $totalDiffs configuration/endpoint difference(s) ($critCount Critical/High) and $($checkDeltas.Count) check regression(s) compared to working server '$workingHost'."
    }

    $Context.ComparisonReport = [PSCustomObject]@{
        WorkingHostname      = $workingHost
        WorkingMode          = $workingMode
        WorkingOverallStatus = $workingStatus
        WorkingGeneratedAt   = $workingGenAt
        CompareFilePath      = $comparePath
        TotalDifferences     = $totalDiffs
        CriticalDifferences  = $critCount
        Differences          = @($diffs.ToArray())
        EndpointDeltas       = @($endpointDeltas.ToArray())
        CheckDeltas          = @($checkDeltas.ToArray())
        Summary              = $summaryText
    }

    $cmpStatus = if ($critCount -gt 0) { 'Fail' } elseif ($totalDiffs -gt 0 -or $checkDeltas.Count -gt 0) { 'Warning' } else { 'Pass' }
    Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'CMP-001' -Category 'Comparison' `
        -Name "Server Comparison vs $workingHost" -Status $cmpStatus -Summary $summaryText `
        -Details "Working server '$workingHost' (Mode=$workingMode, Overall=$workingStatus). Compare diffs in the Server Comparison tab or report.json." `
        -Evidence @{ WorkingHostname = $workingHost; TotalDifferences = $totalDiffs; CriticalDifferences = $critCount; CheckRegressions = $checkDeltas.Count })
}
