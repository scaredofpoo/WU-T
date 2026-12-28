# WU-T Diagnostic Module 02: Windows Update Policy & WSUS Architecture Detection

function Invoke-WUTDiagPolicyAndWSUS {
    param([Parameter(Mandatory = $true)][object]$Context)

    $p = $Context.Providers
    $wuPol = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'
    $auPol = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'
    $wuCfg = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'
    $doPol = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DeliveryOptimization'

    if ($null -eq $wuPol) { $wuPol = @{} }
    if ($null -eq $auPol) { $auPol = @{} }
    if ($null -eq $wuCfg) { $wuCfg = @{} }
    if ($null -eq $doPol) { $doPol = @{} }

    $useWUServer = if ($auPol.ContainsKey('UseWUServer')) { [int]$auPol['UseWUServer'] } else { 0 }
    $wuServer = if ($wuPol.ContainsKey('WUServer')) { ([string]$wuPol['WUServer']).Trim() } else { '' }
    $wuStatusServer = if ($wuPol.ContainsKey('WUStatusServer')) { ([string]$wuPol['WUStatusServer']).Trim() } else { '' }
    $targetGroupEnabled = if ($wuPol.ContainsKey('TargetGroupEnabled')) { [int]$wuPol['TargetGroupEnabled'] } else { 0 }
    $targetGroup = if ($wuPol.ContainsKey('TargetGroup')) { [string]$wuPol['TargetGroup'] } else { '' }
    $disableWUAccess = if ($wuPol.ContainsKey('DisableWindowsUpdateAccess')) { [int]$wuPol['DisableWindowsUpdateAccess'] } else { 0 }
    $doNotConnectInternet = if ($wuPol.ContainsKey('DoNotConnectToWindowsUpdateInternetLocations')) { [int]$wuPol['DoNotConnectToWindowsUpdateInternetLocations'] } else { 0 }
    $disableDualScan = if ($wuPol.ContainsKey('DisableDualScan')) { [int]$wuPol['DisableDualScan'] } else { -1 }
    $deferQuality = if ($wuPol.ContainsKey('DeferQualityUpdates')) { [int]$wuPol['DeferQualityUpdates'] } else { 0 }
    $deferFeature = if ($wuPol.ContainsKey('DeferFeatureUpdates')) { [int]$wuPol['DeferFeatureUpdates'] } else { 0 }
    $proxyBehavior = if ($wuPol.ContainsKey('SetProxyBehaviorForUpdateDetection')) { [int]$wuPol['SetProxyBehaviorForUpdateDetection'] } else { -1 }
    $policyDrivenQuality = if ($wuPol.ContainsKey('SetPolicyDrivenUpdateSourceForQualityUpdates')) { [int]$wuPol['SetPolicyDrivenUpdateSourceForQualityUpdates'] } else { -1 }
    $policyDrivenFeature = if ($wuPol.ContainsKey('SetPolicyDrivenUpdateSourceForFeatureUpdates')) { [int]$wuPol['SetPolicyDrivenUpdateSourceForFeatureUpdates'] } else { -1 }
    $susClientId = if ($wuCfg.ContainsKey('SusClientId')) { [string]$wuCfg['SusClientId'] } else { '' }
    $doDownloadMode = if ($doPol.ContainsKey('DODownloadMode')) { [int]$doPol['DODownloadMode'] } else { -1 }

    # Detect Update Architecture Mode (Direct-to-Microsoft vs WSUS vs Misconfigured Hybrid / Dual-Scan)
    $dualScanConflict = $false
    $mode = 'Direct-to-Microsoft'
    if ($useWUServer -eq 1 -or -not [string]::IsNullOrEmpty($wuServer)) {
        if ($useWUServer -eq 1 -and [string]::IsNullOrEmpty($wuServer)) {
            $mode = 'Misconfigured WSUS'
            $dualScanConflict = $true
        } elseif ($useWUServer -eq 1 -and (
            $policyDrivenQuality -eq 0 -or $policyDrivenFeature -eq 0 -or
            ($deferQuality -eq 1 -and $disableDualScan -ne 1 -and $doNotConnectInternet -ne 1) -or
            ($deferFeature -eq 1 -and $disableDualScan -ne 1 -and $doNotConnectInternet -ne 1)
        )) {
            $mode = 'Misconfigured Hybrid / Dual-Scan'
            $dualScanConflict = $true
        } elseif ($useWUServer -eq 0 -and -not [string]::IsNullOrEmpty($wuServer)) {
            $mode = 'Misconfigured Hybrid / Dual-Scan'
            $dualScanConflict = $true
        } else {
            $mode = 'WSUS'
        }
    }

    $wsusHost = ''
    $wsusPort = 0
    $wsusScheme = ''
    if (-not [string]::IsNullOrEmpty($wuServer)) {
        try {
            $u = New-Object System.Uri($wuServer)
            $wsusHost = $u.Host
            $wsusPort = $u.Port
            $wsusScheme = $u.Scheme.ToLowerInvariant()
        } catch {}
    }

    $state = [PSCustomObject]@{
        DetectedMode         = $mode
        UseWUServer          = $useWUServer
        WUServer             = $wuServer
        WUStatusServer       = $wuStatusServer
        WsusHost             = $wsusHost
        WsusPort             = $wsusPort
        WsusScheme           = $wsusScheme
        TargetGroupEnabled   = $targetGroupEnabled
        TargetGroup          = $targetGroup
        DisableWUAccess      = $disableWUAccess
        DoNotConnectInternet = $doNotConnectInternet
        DisableDualScan      = $disableDualScan
        DeferQualityUpdates  = $deferQuality
        DeferFeatureUpdates  = $deferFeature
        ProxyBehavior        = $proxyBehavior
        PolicyDrivenQuality  = $policyDrivenQuality
        PolicyDrivenFeature  = $policyDrivenFeature
        DualScanConflict     = $dualScanConflict
        SusClientId          = $susClientId
        DODownloadMode       = $doDownloadMode
        BaselineDrift        = @()
    }
    $Context.PolicyState = $state
    $Context.DetectedMode = $mode

    # Check 1: Detected Update Architecture
    $modeStatus = if ($mode -like 'Misconfigured*') { 'Warning' } else { 'Info' }
    $modeSummary = "Update mode: $mode"
    if (-not [string]::IsNullOrEmpty($wuServer)) {
        $modeSummary += " (WUServer=$wuServer, UseWUServer=$useWUServer)"
    }
    Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-001' -Category 'Policy/WSUS' `
        -Name 'Update Delivery Architecture' -Status $modeStatus -Summary $modeSummary `
        -Evidence @{
            Mode                 = $mode
            UseWUServer          = $useWUServer
            WUServer             = $wuServer
            WUStatusServer       = $wuStatusServer
            TargetGroup          = $targetGroup
            DODownloadMode       = $doDownloadMode
            ProxyBehavior        = $proxyBehavior
        })

    # Check 2: DisableWindowsUpdateAccess
    if ($disableWUAccess -eq 1) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-002' -Category 'Policy/WSUS' `
            -Name 'Windows Update Access Policy' -Status 'Critical' `
            -Summary 'Group Policy DisableWindowsUpdateAccess=1 blocks interactive/standard Windows Update scans.' `
            -ErrorCodes @('0x8024002e'))
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-002' -Category 'Policy/WSUS' `
            -Name 'Windows Update Access Policy' -Status 'Pass' -Summary 'Windows Update access is not blocked by policy.')
    }

    # Check 3: WSUS configuration & Dual-Scan conflicts
    if ($useWUServer -eq 1 -and [string]::IsNullOrEmpty($wuServer)) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-003' -Category 'Policy/WSUS' `
            -Name 'WSUS Server Configuration' -Status 'Critical' `
            -Summary 'UseWUServer=1 is set, but WUServer URL is empty.' -ErrorCodes @('0x80244011'))
    } elseif ($dualScanConflict) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-003' -Category 'Policy/WSUS' `
            -Name 'WSUS & Dual-Scan Conflict Check' -Status 'Fail' `
            -Summary 'Conflicting WSUS + Dual-Scan / Deferral / WUServer policy detected.' `
            -Details 'Server is configured with WSUS settings alongside Microsoft Update deferral/source policies or UseWUServer=0 while WUServer is populated.' `
            -Evidence @{
                UseWUServer          = $useWUServer
                WUServer             = $wuServer
                DeferQualityUpdates  = $deferQuality
                DeferFeatureUpdates  = $deferFeature
                DisableDualScan      = $disableDualScan
                DoNotConnectInternet = $doNotConnectInternet
                PolicyDrivenQuality  = $policyDrivenQuality
                PolicyDrivenFeature  = $policyDrivenFeature
            } -ErrorCodes @('0x8024500c'))
    } elseif ($mode -eq 'WSUS') {
        $wsusNote = "Configured for WSUS at $wuServer"
        $wsusStatus = 'Pass'
        if ($wsusScheme -eq 'http' -and $wsusPort -notin @(80, 8530)) {
            $wsusStatus = 'Warning'
            $wsusNote += " (non-standard HTTP port $wsusPort)"
        } elseif ($wsusScheme -eq 'https' -and $wsusPort -notin @(443, 8531)) {
            $wsusStatus = 'Warning'
            $wsusNote += " (non-standard HTTPS port $wsusPort)"
        }
        if ($wsusScheme -eq 'http') {
            $wsusNote += ' | Note: HTTP WSUS relies on unencrypted metadata channel (consider HTTPS 8531).'
        }
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-003' -Category 'Policy/WSUS' `
            -Name 'WSUS Server Configuration' -Status $wsusStatus -Summary $wsusNote `
            -Evidence @{ WUServer = $wuServer; WUStatusServer = $wuStatusServer; TargetGroup = $targetGroup; SusClientId = $susClientId })
    }

    # Check 4: WSUS SusClientId presence (if WSUS mode)
    if ($mode -eq 'WSUS' -and [string]::IsNullOrEmpty($susClientId)) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-004' -Category 'Policy/WSUS' `
            -Name 'WSUS SusClientId' -Status 'Warning' `
            -Summary 'SusClientId is empty; WSUS registration has not completed yet or was recently reset.' `
            -RemediationIds @('REM-WSUS-RESETID'))
    }

    # Check 5: SetProxyBehaviorForUpdateDetection alert
    if ($proxyBehavior -in @(0, 1, 2, 3)) {
        $pbDesc = switch ($proxyBehavior) {
            0 { '0 (System proxy only - default)' }
            1 { '1 (User proxy fallback allowed)' }
            2 { '2 (User proxy only - can break SYSTEM scans!)' }
            3 { '3 (Fallback to user proxy with user credentials)' }
        }
        $pbStatus = if ($proxyBehavior -eq 2) { 'Warning' } else { 'Info' }
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-005' -Category 'Policy/WSUS' `
            -Name 'Update Detection Proxy Behavior Policy' -Status $pbStatus `
            -Summary "SetProxyBehaviorForUpdateDetection=$pbDesc")
    }

    # Check 6: Baseline Drift (optional -ConfigPath)
    if ($null -ne $Context.Baseline) {
        $drifts = @()
        $b = $Context.Baseline
        if (-not [string]::IsNullOrEmpty($b.ExpectedUpdateMode) -and $mode -ne $b.ExpectedUpdateMode) {
            $drifts += "Update mode drift: expected '$($b.ExpectedUpdateMode)', actual '$mode'."
        }
        if (-not [string]::IsNullOrEmpty($b.ExpectedWsusServer) -and $wuServer.TrimEnd('/').ToLowerInvariant() -ne $b.ExpectedWsusServer.TrimEnd('/').ToLowerInvariant()) {
            $drifts += "WSUS server drift: expected '$($b.ExpectedWsusServer)', actual '$wuServer'."
        }
        $state.BaselineDrift = $drifts
        if ($drifts.Count -gt 0) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-006' -Category 'Policy/WSUS' `
                -Name 'Policy/WSUS Baseline Drift' -Status 'Warning' `
                -Summary ($drifts -join ' ') -Evidence @{ Drifts = $drifts; Config = $b.SourcePath })
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'POL-006' -Category 'Policy/WSUS' `
                -Name 'Policy/WSUS Baseline Drift' -Status 'Pass' -Summary 'Policy and WSUS settings match baseline configuration.')
        }
    }

    # Capture raw policy snapshot for support bundle
    $Context.RawArtifacts['policy-snapshot.json'] = [PSCustomObject]@{
        WindowsUpdate = $wuPol
        AU            = $auPol
        DeliveryOpt   = $doPol
    }
}
