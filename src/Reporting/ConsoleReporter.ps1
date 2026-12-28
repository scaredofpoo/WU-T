# WU-T ASCII-Safe Server Core Compatible Console Reporter

function Write-WUTConsoleReport {
    param([Parameter(Mandatory = $true)][object]$Context)

    $esc = { param($t) return (Invoke-WUTRedactText -Context $Context -Text ([string]$t)) }
    $hostDisplay = & $esc $Context.Hostname
    $osCap = if ($Context.OSInfo) { [string]$Context.OSInfo.Caption } else { 'Windows Server' }
    $modeDisplay = $Context.DetectedMode

    Write-Host ''
    Write-Host '=========================================================================' -ForegroundColor Cyan
    Write-Host "  WU-T Windows Update Diagnostics v$($Context.ToolVersion)  |  $hostDisplay" -ForegroundColor Cyan
    Write-Host '=========================================================================' -ForegroundColor Cyan
    Write-Host "  OS / Build   : $osCap (Build $($Context.OSInfo.BuildNumber)) | Elevated: $($Context.IsElevated)"
    Write-Host "  Update Mode  : $modeDisplay | Profile: $(if ($Context.Options.Deep) { 'DEEP' } else { 'FAST (Read-Only)' }) | Redacted: $($Context.Options.Redact)"
    if ($Context.ProxyState) {
        $pStr = if ($Context.ProxyState.WinHttpProxy) { & $esc $Context.ProxyState.WinHttpProxy } else { 'DIRECT' }
        Write-Host "  WinHTTP      : $pStr (Access=$($Context.ProxyState.WinHttpAccess))"
    }
    Write-Host "  Duration     : $([math]::Round($Context.DurationSeconds, 2))s | RunId: $($Context.RunId)"

    $statusColor = switch ($Context.OverallStatus) {
        'Healthy'  { 'Green' }
        'Degraded' { 'Yellow' }
        default    { 'Red' }
    }
    Write-Host '-------------------------------------------------------------------------' -ForegroundColor DarkGray
    Write-Host ("  OVERALL STATUS: [{0}]  (ExitCode={1})" -f $Context.OverallStatus.ToUpperInvariant(), $Context.ExitCode) -ForegroundColor $statusColor
    Write-Host '-------------------------------------------------------------------------' -ForegroundColor DarkGray

    if ($Context.Warnings.Count -gt 0) {
        Write-Host ''
        Write-Host 'NOTICES:' -ForegroundColor Yellow
        foreach ($w in $Context.Warnings) {
            Write-Host ("  [WARN] " + (& $esc $w)) -ForegroundColor Yellow
        }
    }

    # Ranked Root Causes
    Write-Host ''
    Write-Host "RANKED ROOT CAUSES ($($Context.RootCauses.Count)):" -ForegroundColor White
    if ($Context.RootCauses.Count -eq 0) {
        Write-Host '  [PASS] No blocking root causes identified.' -ForegroundColor Green
    } else {
        $idx = 1
        foreach ($rc in $Context.RootCauses) {
            $rcColor = switch ($rc.Severity) {
                'Critical' { 'Red' }
                'High'     { 'Red' }
                'Medium'   { 'Yellow' }
                default    { 'Cyan' }
            }
            $tag = switch ($rc.Severity) {
                'Critical' { '[CRIT]' }
                'High'     { '[FAIL]' }
                'Medium'   { '[WARN]' }
                default    { '[INFO]' }
            }
            Write-Host ("  {0}. {1} {2} ({3}% confidence) [{4}]" -f $idx, $tag, (& $esc $rc.Title), $rc.Confidence, $rc.Id) -ForegroundColor $rcColor
            Write-Host ("     " + (& $esc $rc.Explanation)) -ForegroundColor Gray
            foreach ($ev in ($rc.Evidence | Select-Object -First 3)) {
                Write-Host ("       - " + (& $esc $ev)) -ForegroundColor DarkGray
            }
            if ($rc.RemediationIds.Count -gt 0) {
                Write-Host ("     Fix ID(s): " + ($rc.RemediationIds -join ', ')) -ForegroundColor Cyan
            }
            if ($rc.RequiresExternalTeam) {
                Write-Host ("     ESCALATE : " + (& $esc $rc.ExternalTeamAction)) -ForegroundColor Magenta
            }
            $idx++
        }
    }

    # Category Health Summary Matrix
    Write-Host ''
    Write-Host 'CATEGORY HEALTH SUMMARY:' -ForegroundColor White
    $groups = $Context.Checks | Group-Object Category
    foreach ($g in $groups) {
        $crit = @($g.Group | Where-Object { $_.Status -eq 'Critical' }).Count
        $fail = @($g.Group | Where-Object { $_.Status -eq 'Fail' }).Count
        $warn = @($g.Group | Where-Object { $_.Status -eq 'Warning' }).Count
        $pass = @($g.Group | Where-Object { $_.Status -eq 'Pass' }).Count
        $skip = @($g.Group | Where-Object { $_.Status -eq 'Skipped' }).Count
        $badge = if ($crit -gt 0) { '[CRIT]' } elseif ($fail -gt 0) { '[FAIL]' } elseif ($warn -gt 0) { '[WARN]' } else { '[PASS]' }
        $bColor = if ($crit -gt 0 -or $fail -gt 0) { 'Red' } elseif ($warn -gt 0) { 'Yellow' } else { 'Green' }
        Write-Host ("  {0} {1,-20} Pass={2} Warn={3} Fail={4} Crit={5} Skip={6}" -f $badge, $g.Name, $pass, $warn, $fail, $crit, $skip) -ForegroundColor $bColor
    }

    # Endpoint Probe Matrix (with O(1) lookup for A/B & SYSTEM columns)
    $curEps = @()
    $tpMap = @{}
    $tdMap = @{}
    $sysMap = @{}
    foreach ($er in $Context.EndpointResults) {
        switch ($er.Profile) {
            'Current'    { $curEps += $er }
            'TestProxy'  { if (-not $tpMap.ContainsKey($er.Endpoint)) { $tpMap[$er.Endpoint] = $er } }
            'TestDirect' { if (-not $tdMap.ContainsKey($er.Endpoint)) { $tdMap[$er.Endpoint] = $er } }
            'System'     { if (-not $sysMap.ContainsKey($er.Endpoint)) { $sysMap[$er.Endpoint] = $er } }
        }
    }
    if ($curEps.Count -gt 0) {
        $hasTestProxy = ($tpMap.Count -gt 0)
        $hasTestDirect = ($tdMap.Count -gt 0)
        $hasSystem = ($sysMap.Count -gt 0)
        Write-Host ''
        Write-Host 'ENDPOINT & TLS MATRIX:' -ForegroundColor White
        $hdr = "  {0,-26} {1,-10} {2,-6} {3,-10}" -f 'Endpoint', 'Current', 'HTTP', 'Range/TLS'
        if ($hasTestProxy) { $hdr += " {0,-10}" -f 'TestProxy' }
        if ($hasTestDirect) { $hdr += " {0,-10}" -f 'TestDirect' }
        if ($hasSystem) { $hdr += " {0,-10}" -f 'SYSTEM' }
        Write-Host $hdr -ForegroundColor DarkGray
        foreach ($ep in $curEps) {
            $rt = if ($null -ne $ep.RangeSupported) { if ($ep.RangeSupported) { '206-OK' } else { 'NO-206' } } elseif ($ep.SslInspectionDetected) { 'MITM' } elseif ($ep.TlsProtocol) { $ep.TlsProtocol } else { '-' }
            $line = "  {0,-26} {1,-10} {2,-6} {3,-10}" -f $ep.Endpoint.Substring(0, [Math]::Min(25, $ep.Endpoint.Length)), $ep.Status, $ep.HttpStatus, $rt
            if ($hasTestProxy) {
                $alt = $tpMap[$ep.Endpoint]
                $line += " {0,-10}" -f $(if ($alt) { "$($alt.Status)/$($alt.HttpStatus)" } else { '-' })
            }
            if ($hasTestDirect) {
                $alt = $tdMap[$ep.Endpoint]
                $line += " {0,-10}" -f $(if ($alt) { "$($alt.Status)/$($alt.HttpStatus)" } else { '-' })
            }
            if ($hasSystem) {
                $alt = $sysMap[$ep.Endpoint]
                $line += " {0,-10}" -f $(if ($alt) { "$($alt.Status)/$($alt.HttpStatus)" } else { '-' })
            }
            $lc = switch ($ep.Status) { 'Pass' { 'Green' } 'Warning' { 'Yellow' } default { 'Red' } }
            Write-Host $line -ForegroundColor $lc
        }
    }

    # Server Comparison (vs Working Server) if -CompareWith was used
    if ($null -ne $Context.ComparisonReport) {
        $cr = $Context.ComparisonReport
        Write-Host ''
        Write-Host ("SERVER COMPARISON (vs {0}):" -f (& $esc $cr.WorkingHostname)) -ForegroundColor White
        Write-Host ("  " + (& $esc $cr.Summary)) -ForegroundColor $(if ($cr.CriticalDifferences -gt 0) { 'Red' } elseif ($cr.TotalDifferences -gt 0) { 'Yellow' } else { 'Green' })
        if ($cr.Differences.Count -gt 0) {
            Write-Host ("  {0,-9} {1,-16} {2,-26} {3,-22} {4}" -f 'Impact', 'Category', 'Setting', 'Working', 'Current') -ForegroundColor DarkGray
            foreach ($df in ($cr.Differences | Select-Object -First 15)) {
                $dc = switch ($df.Impact) { 'Critical' { 'Red' } 'High' { 'Red' } 'Medium' { 'Yellow' } default { 'Gray' } }
                $itemShort = if ($df.Item.Length -gt 25) { $df.Item.Substring(0, 22) + '...' } else { $df.Item }
                $wVal = & $esc $df.WorkingServer
                $cVal = & $esc $df.CurrentServer
                if ($wVal.Length -gt 21) { $wVal = $wVal.Substring(0, 18) + '...' }
                Write-Host ("  {0,-9} {1,-16} {2,-26} {3,-22} {4}" -f "[$($df.Impact.ToUpperInvariant())]", $df.Category, $itemShort, $wVal, $cVal) -ForegroundColor $dc
            }
            if ($cr.Differences.Count -gt 15) {
                Write-Host ("  ... and $($cr.Differences.Count - 15) more difference(s) in report.html / report.json.") -ForegroundColor DarkGray
            }
        }
    }

    # Remediation Outcomes if any ran
    if ($Context.RemediationOutcomes.Count -gt 0) {
        Write-Host ''
        Write-Host 'REMEDIATION OUTCOMES:' -ForegroundColor White
        foreach ($ro in $Context.RemediationOutcomes) {
            $rc = switch ($ro.ActionTaken) { 'Applied' { 'Green' } 'WhatIf' { 'Cyan' } 'Failed' { 'Red' } default { 'Yellow' } }
            Write-Host ("  [{0}] {1} ({2}) - {3}" -f $ro.ActionTaken.ToUpperInvariant(), $ro.Id, $ro.RiskTier, (& $esc $ro.Details)) -ForegroundColor $rc
            if ($ro.VerificationMessage) {
                Write-Host ("     Verify: " + (& $esc $ro.VerificationMessage)) -ForegroundColor Gray
            }
        }
    }

    # Saved Report Paths
    if ($Context.ReportFiles -and $Context.ReportFiles.Count -gt 0) {
        Write-Host ''
        Write-Host 'SAVED ARTIFACTS:' -ForegroundColor Cyan
        foreach ($k in $Context.ReportFiles.Keys) {
            Write-Host ("  {0,-18}: {1}" -f $k, $Context.ReportFiles[$k])
        }
    }

    Write-Host '=========================================================================' -ForegroundColor Cyan
    Write-Host ''
}
