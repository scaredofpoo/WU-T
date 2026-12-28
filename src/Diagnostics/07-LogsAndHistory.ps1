# WU-T Diagnostic Module 07: Event Logs (Active vs Historical), ReportingEvents.log, CBS/DPX, Legacy Log, Out-of-Process WUA Worker

function Invoke-WUTDiagLogsAndHistory {
    param([Parameter(Mandatory = $true)][object]$Context)

    $p = $Context.Providers
    $since = (Get-Date).AddDays(-14)
    $codeCounts = @{}
    $timeline = New-Object System.Collections.Generic.List[object]

    $recordCode = {
        param([string]$Code)
        $canon = ConvertTo-WUTCanonicalErrorCode -Code $Code
        if ($canon -match '^0x8[0-9a-f]{7}$') {
            if ($codeCounts.ContainsKey($canon)) {
                $codeCounts[$canon] = [int]$codeCounts[$canon] + 1
            } else {
                $codeCounts[$canon] = 1
            }
        }
    }

    # 1. WindowsUpdateClient Operational Event Log (IDs 19,20,25,26,31,41,43,44)
    $wuEvents = @(& $p.GetEventLogEntries -LogName 'Microsoft-Windows-WindowsUpdateClient/Operational' -StartTime $since -MaxEvents 80 -Ids @(19, 20, 25, 26, 31, 41, 43, 44))
    $wuFailEvents = @($wuEvents | Where-Object { $_.Id -in @(20, 25, 31) -or $_.Level -match '(?i)Error|Warning' })
    $wuSuccessEvents = @($wuEvents | Where-Object { $_.Id -in @(19, 26) })

    $latestFailureTime = $null
    foreach ($fe in $wuFailEvents) {
        try {
            $ft = [datetime]::Parse([string]$fe.TimeCreated, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
            if ($null -eq $latestFailureTime -or $ft -gt $latestFailureTime) { $latestFailureTime = $ft }
        } catch {}
    }
    $latestSuccessTime = $null
    foreach ($se in $wuSuccessEvents) {
        try {
            $st = [datetime]::Parse([string]$se.TimeCreated, [System.Globalization.CultureInfo]::InvariantCulture, [System.Globalization.DateTimeStyles]::RoundtripKind)
            if ($null -eq $latestSuccessTime -or $st -gt $latestSuccessTime) { $latestSuccessTime = $st }
        } catch {}
    }
    $failuresHistoricalOnly = ($null -ne $latestFailureTime -and $null -ne $latestSuccessTime -and $latestSuccessTime -gt $latestFailureTime)

    foreach ($ev in $wuEvents) {
        $codes = Extract-WUTErrorCodesFromText -Text ([string]$ev.Message)
        foreach ($c in $codes) { & $recordCode $c }
        if ($ev.Id -in @(20, 25, 31) -or $codes.Count -gt 0) {
            $timeline.Add([PSCustomObject]@{
                Timestamp  = [string]$ev.TimeCreated
                Source     = "WUClient Event $($ev.Id)"
                Level      = [string]$ev.Level
                ErrorCodes = @($codes)
                Message    = ([string]$ev.Message).Trim()
            })
        }
    }

    # 2. Setup Event Log
    $setupEvents = @(& $p.GetEventLogEntries -LogName 'Setup' -StartTime $since -MaxEvents 30 -Ids @())
    foreach ($ev in $setupEvents) {
        $codes = Extract-WUTErrorCodesFromText -Text ([string]$ev.Message)
        foreach ($c in $codes) { & $recordCode $c }
        if ($ev.Level -match '(?i)Error' -or $codes.Count -gt 0) {
            $timeline.Add([PSCustomObject]@{
                Timestamp  = [string]$ev.TimeCreated
                Source     = "Setup Event $($ev.Id)"
                Level      = [string]$ev.Level
                ErrorCodes = @($codes)
                Message    = ([string]$ev.Message).Trim()
            })
        }
    }

    # 3. System Event Log (Schannel 36874/36887/36888, SCM 7000/7023/7031/7034, BITS)
    $sysEvents = @(& $p.GetEventLogEntries -LogName 'System' -StartTime $since -MaxEvents 40 -Ids @(36874, 36887, 36888, 7000, 7023, 7031, 7034, 16392))
    $schannelEvents = @($sysEvents | Where-Object { $_.Id -in @(36874, 36887, 36888) })
    foreach ($ev in $sysEvents) {
        $codes = Extract-WUTErrorCodesFromText -Text ([string]$ev.Message)
        foreach ($c in $codes) { & $recordCode $c }
        if ($ev.Id -in @(36874, 36887, 36888) -or ($ev.Message -match '(?i)wuauserv|bits|cryptsvc|trustedinstaller|windows update')) {
            $timeline.Add([PSCustomObject]@{
                Timestamp  = [string]$ev.TimeCreated
                Source     = "System Event $($ev.Id) ($($ev.ProviderName))"
                Level      = [string]$ev.Level
                ErrorCodes = @($codes)
                Message    = ([string]$ev.Message).Trim()
            })
        }
    }

    # 4. ReportingEvents.log
    $repLines = @(& $p.GetFileContentTail -Path 'C:\Windows\SoftwareDistribution\ReportingEvents.log' -TailLines 200)
    $repFailuresList = New-Object System.Collections.Generic.List[string]
    foreach ($line in $repLines) {
        if ($line -match '(?i)\bFailure\b') {
            $repFailuresList.Add($line)
            $codes = Extract-WUTErrorCodesFromText -Text $line
            foreach ($c in $codes) { & $recordCode $c }
            $parts = $line -split "`t"
            $ts = if ($parts.Count -ge 2) { $parts[1].Trim() } else { '' }
            $msg = if ($parts.Count -ge 7) { $parts[6].Trim() } else { $line.Trim() }
            $timeline.Add([PSCustomObject]@{
                Timestamp  = $ts
                Source     = 'ReportingEvents.log'
                Level      = 'Error'
                ErrorCodes = @($codes)
                Message    = $msg
            })
        }
    }
    $repFailures = @($repFailuresList.ToArray())

    # 5. CBS.log tail analysis (single pass including 0x800f0816 / Failed to stage execution chain / DPX progress)
    $cbsLines = @(& $p.GetFileContentTail -Path 'C:\Windows\Logs\CBS\CBS.log' -TailLines 300)
    $cbsErrorsList = New-Object System.Collections.Generic.List[string]
    $cbsCodesList = New-Object System.Collections.Generic.List[string]
    $cbsCodesSeen = @{}
    $dpxCount = 0
    $lastDpxLine = ''
    foreach ($line in $cbsLines) {
        if ($line -match 'DPX progress:') {
            $dpxCount++
            $lastDpxLine = $line.Trim()
        }
        if ($line -match '(?i),\s*Error\s|CBS_E_|0x800f[0-9a-f]{4}|0x800737[0-9a-f]{2}|STATUS_|Failed to stage execution chain') {
            $cbsErrorsList.Add($line.Trim())
            $codes = Extract-WUTErrorCodesFromText -Text $line
            foreach ($c in $codes) {
                & $recordCode $c
                if (-not $cbsCodesSeen.ContainsKey($c)) {
                    $cbsCodesSeen[$c] = $true
                    $cbsCodesList.Add($c)
                }
            }
        }
    }
    $cbsErrors = @($cbsErrorsList.ToArray())
    $cbsCodes = @($cbsCodesList.ToArray())

    # 6. Legacy WindowsUpdate.log (Server 2012 R2 or if present)
    $legacyWuLines = @(& $p.GetFileContentTail -Path 'C:\Windows\WindowsUpdate.log' -TailLines 200)
    $legacyWuErrorsList = New-Object System.Collections.Generic.List[string]
    foreach ($line in $legacyWuLines) {
        if ($line -match '(?i)WARNING:|FATAL:|ERROR:|0x8[0-9a-f]{7}') {
            $legacyWuErrorsList.Add($line.Trim())
            $codes = Extract-WUTErrorCodesFromText -Text $line
            foreach ($c in $codes) { & $recordCode $c }
        }
    }
    $legacyWuErrors = @($legacyWuErrorsList.ToArray())

    # 7. Out-of-process WUA COM History (with timeout + stage trace + deduplicated per-update install summary)
    $wuaTimeout = if ($Context.Options.WuaTimeoutSeconds) { [int]$Context.Options.WuaTimeoutSeconds } else { 60 }
    $wuaHist = & $p.GetWuaHistory $wuaTimeout
    $wuaTimedOut = $false
    $wuaLastStage = ''
    $wuaInstallSummary = $null
    if ($null -ne $wuaHist) {
        if ($wuaHist.PSObject.Properties['TimedOut'] -and $wuaHist.TimedOut) {
            $wuaTimedOut = $true
            $wuaLastStage = if ($wuaHist.PSObject.Properties['LastStage']) { [string]$wuaHist.LastStage } else { '' }
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-005' -Category 'Logs/History' `
                -Name 'WUA COM Responsiveness' -Status 'Critical' `
                -Summary "WUA History worker timed out after ${wuaTimeout}s (last stage: $wuaLastStage). Only child worker was stopped." `
                -Details 'WUA COM hang during QueryHistory/GetTotalHistoryCount strongly suggests a locked or corrupt SoftwareDistribution\DataStore.edb.' `
                -Evidence @{ LastStage = $wuaLastStage; TimeoutSeconds = $wuaTimeout } `
                -RemediationIds @('REM-WUCACHE-RESET'))
        } elseif ($wuaHist.Available) {
            foreach ($h in $wuaHist.History) {
                if ($h.HResult -and $h.HResult -ne '0x00000000') {
                    & $recordCode ([string]$h.HResult)
                }
            }
            # Deduplicate installation operations (Operation == 1) by UpdateId/Title -> latest ResultCode per update
            $installOps = @($wuaHist.History | Where-Object { $null -ne $_ -and (-not $_.PSObject.Properties['Operation'] -or [int]$_.Operation -eq 1) })
            if ($installOps.Count -gt 0) {
                $grouped = @($installOps | Group-Object {
                    if ($_.PSObject.Properties['UpdateId'] -and -not [string]::IsNullOrEmpty([string]$_.UpdateId)) { [string]$_.UpdateId } else { [string]$_.Title }
                })
                $latestPerUpdate = @($grouped | ForEach-Object { $_.Group | Sort-Object Date -Descending | Select-Object -First 1 })
                $succCnt = @($latestPerUpdate | Where-Object { [int]$_.ResultCode -eq 2 }).Count
                $partCnt = @($latestPerUpdate | Where-Object { [int]$_.ResultCode -eq 3 }).Count
                $failCnt = @($latestPerUpdate | Where-Object { [int]$_.ResultCode -in @(4, 5) }).Count
                $wuaInstallSummary = [PSCustomObject]@{
                    DistinctUpdates = $latestPerUpdate.Count
                    Succeeded       = $succCnt
                    Partial         = $partCnt
                    FailedOrAborted = $failCnt
                    LatestEntries   = @($latestPerUpdate | Sort-Object Date -Descending | Select-Object -First 15)
                }
            }
        }
    }

    # 8. Offline Cached Metadata Search (-OfflineSearch or -Deep)
    $offlineSearchResult = $null
    if (($Context.Options.OfflineSearch -or $Context.Options.Deep) -and $p.ContainsKey('InvokeWuaOfflineSearch') -and $null -ne $p.InvokeWuaOfflineSearch) {
        $offlineSearchResult = & $p.InvokeWuaOfflineSearch $wuaTimeout
        if ($null -ne $offlineSearchResult) {
            if ($offlineSearchResult.Success) {
                $dlCount = @($offlineSearchResult.Entries | Where-Object { $_.IsDownloaded }).Count
                Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-OFFLINE-WUA' -Category 'Logs/History' `
                    -Name 'Offline Cached Update Search' -Status 'Info' `
                    -Summary "Offline cache shows $($offlineSearchResult.UpdateCount) applicable update(s) ($dlCount already downloaded locally)." `
                    -Evidence @{ UpdateCount = $offlineSearchResult.UpdateCount; DownloadedCount = $dlCount; ResultCode = $offlineSearchResult.ResultCode })
            } else {
                Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-OFFLINE-WUA' -Category 'Logs/History' `
                    -Name 'Offline Cached Update Search' -Status 'Warning' `
                    -Summary "Offline WUA search failed: $($offlineSearchResult.Error)")
            }
        }
    }

    # 9. Deep mode: live Online WUA Search Probe + ETL merge (2016+)
    $deepSearchResult = $null
    $deepEtlMerged = $false
    if ($Context.Options.Deep) {
        $deepSearchResult = & $p.InvokeWuaSearch -TimeoutSeconds 90
        if ($null -ne $deepSearchResult) {
            if ($deepSearchResult.Success) {
                Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-DEEP-WUA' -Category 'Logs/History' `
                    -Name 'Deep Live WUA Search Probe' -Status 'Pass' `
                    -Summary "Live WUA search succeeded: $($deepSearchResult.UpdateCount) applicable update(s) found.")
            } else {
                $scodes = Extract-WUTErrorCodesFromText -Text ([string]$deepSearchResult.Error)
                foreach ($c in $scodes) { & $recordCode $c }
                Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-DEEP-WUA' -Category 'Logs/History' `
                    -Name 'Deep Live WUA Search Probe' -Status 'Fail' `
                    -Summary "Live WUA search failed: $($deepSearchResult.Error)" -ErrorCodes $scodes)
            }
        }
        if ($Context.OSInfo -and -not $Context.OSInfo.IsServer2012R2 -and $Context.IsElevated) {
            $etlRes = & $p.InvokeProcess -FilePath 'powershell.exe' -Arguments '-NoProfile -NonInteractive -Command "Get-WindowsUpdateLog -LogPath C:\Windows\Temp\WU-T_Merged.log -ForceFlush"' -TimeoutSeconds 120
            $deepEtlMerged = ($etlRes.ExitCode -eq 0)
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-DEEP-ETL' -Category 'Logs/History' `
                -Name 'Deep ETL Log Merge (Get-WindowsUpdateLog)' -Status $(if ($deepEtlMerged) { 'Pass' } else { 'Warning' }) `
                -Summary $(if ($deepEtlMerged) { 'Merged Windows Update ETL logs successfully.' } else { "ETL merge returned exit $($etlRes.ExitCode)." }))
        }
    }

    # Include BITS error codes if already collected
    if ($Context.ServicesState -and $Context.ServicesState.BitsErrorCodes) {
        foreach ($bc in $Context.ServicesState.BitsErrorCodes) { & $recordCode $bc }
    }

    # Decode all distinct error codes via ErrorCatalog
    $decodedErrorsList = New-Object System.Collections.Generic.List[object]
    foreach ($code in ($codeCounts.Keys | Sort-Object { $codeCounts[$_] } -Descending)) {
        $resolved = Resolve-WUTErrorCode -Code $code
        $decodedErrorsList.Add([PSCustomObject]@{
            Code        = $resolved.Code
            Count       = [int]$codeCounts[$code]
            Known       = $resolved.Known
            Symbol      = $resolved.Symbol
            Category    = $resolved.Category
            Severity    = $resolved.Severity
            Description = $resolved.Description
        })
    }
    $decodedErrors = @($decodedErrorsList.ToArray())

    # Summarize Event Log / ReportingEvents (distinguishing Active vs Historical failures!)
    if ($wuFailEvents.Count -gt 0 -or $repFailures.Count -gt 0) {
        $topCodes = @($decodedErrors | Select-Object -First 4 | ForEach-Object { "$($_.Code) ($($_.Symbol), x$($_.Count))" }) -join '; '
        if ($failuresHistoricalOnly -and $repFailures.Count -eq 0) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-001' -Category 'Logs/History' `
                -Name 'Windows Update Failure History' -Status 'Info' `
                -Summary "Historical failures only ($($wuFailEvents.Count) earlier event(s)); a newer successful scan/install occurred at $($latestSuccessTime.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')). Top historical: $topCodes" `
                -ErrorCodes @($decodedErrors | Select-Object -First 8 | ForEach-Object { $_.Code }))
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-001' -Category 'Logs/History' `
                -Name 'Windows Update Failure History' -Status 'Fail' `
                -Summary "$($wuFailEvents.Count) WU event failure(s), $($repFailures.Count) ReportingEvents failure(s). Top: $topCodes" `
                -ErrorCodes @($decodedErrors | Select-Object -First 8 | ForEach-Object { $_.Code }))
        }
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-001' -Category 'Logs/History' `
            -Name 'Windows Update Failure History' -Status 'Pass' `
            -Summary 'No Windows Update client failure events detected in the last 14 days.')
    }

    if ($schannelEvents.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-002' -Category 'Logs/History' `
            -Name 'Schannel TLS Event Errors' -Status 'Fail' `
            -Summary "$($schannelEvents.Count) Schannel TLS error event(s) (36874/36887/36888) in System log." `
            -ErrorCodes @('0x80072f7d') -RemediationIds @('REM-TLS12-ENABLE'))
    }

    if ($cbsErrors.Count -gt 0) {
        $dpxNote = if ($dpxCount -gt 0) { " (DPX progress entries: $dpxCount)" } else { '' }
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-003' -Category 'Logs/History' `
            -Name 'CBS.log Servicing Errors' -Status 'Fail' `
            -Summary "Found $($cbsErrors.Count) error/staging line(s) in CBS.log tail${dpxNote}." `
            -Details ($cbsErrors | Select-Object -First 5 | Out-String).Trim() `
            -ErrorCodes $cbsCodes -RemediationIds @('REM-DISM-RESTORE'))
    } else {
        $dpxNote = if ($dpxCount -gt 0) { " ($dpxCount DPX progress entries; last: $lastDpxLine)" } else { '' }
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-003' -Category 'Logs/History' `
            -Name 'CBS.log Servicing Errors' -Status 'Pass' -Summary "No recent CBS.log errors detected${dpxNote}.")
    }

    if ($legacyWuErrors.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'LOG-004' -Category 'Logs/History' `
            -Name 'Legacy WindowsUpdate.log Errors' -Status 'Warning' `
            -Summary "Found $($legacyWuErrors.Count) error/warning line(s) in legacy WindowsUpdate.log.")
    }

    $sortedTimeline = @($timeline.ToArray() | Sort-Object Timestamp -Descending | Select-Object -First 50)

    $Context.LogsState = [PSCustomObject]@{
        WuEventsCount          = $wuEvents.Count
        WuFailEventsCount      = $wuFailEvents.Count
        FailuresHistoricalOnly = $failuresHistoricalOnly
        ReportingFailCount     = $repFailures.Count
        SchannelErrorCount     = $schannelEvents.Count
        CbsErrorCount          = $cbsErrors.Count
        DpxProgressCount       = $dpxCount
        LastDpxProgress        = $lastDpxLine
        LegacyWuErrorCount     = $legacyWuErrors.Count
        CbsErrorSample         = @($cbsErrors | Select-Object -First 15)
        LegacyWuErrorSample    = @($legacyWuErrors | Select-Object -First 15)
        DecodedErrors          = $decodedErrors
        Timeline               = $sortedTimeline
        WuaHistory             = $wuaHist
        WuaTimedOut            = $wuaTimedOut
        WuaLastStage           = $wuaLastStage
        WuaInstallSummary      = $wuaInstallSummary
        OfflineSearchResult    = $offlineSearchResult
        DeepSearchResult       = $deepSearchResult
        DeepEtlMerged          = $deepEtlMerged
    }

    $Context.RawArtifacts['cbs-errors.txt'] = ($cbsErrors -join "`r`n")
    $Context.RawArtifacts['reporting-failures.txt'] = ($repFailures -join "`r`n")
    if ($legacyWuErrors.Count -gt 0) {
        $Context.RawArtifacts['windowsupdate-legacy-errors.txt'] = ($legacyWuErrors -join "`r`n")
    }
}
