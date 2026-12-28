# Unit Tests: v1.2.0 Features (WUA Worker Timeout, Historical Failures, Offline Search,
# DataStore/Reparse, Servicing Guards, Netsh Dump/Validation, Selective -Checks, -CompareWith)

# 1. ErrorCatalog 0x800f0816 + CBS DPX staging marker detection
$dpxErr = Resolve-WUTErrorCode -Code '0x800f0816'
Assert-True $dpxErr.Known '0x800f0816 is in ErrorCatalog'
Assert-Equal $dpxErr.Symbol 'CBS_E_DPX_JOB_STATE_SAVED' '0x800f0816 maps to CBS_E_DPX_JOB_STATE_SAVED'

$pCbs = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$pCbs._State.FileTails['C:\Windows\Logs\CBS\CBS.log'] = @(
    '2026-12-27 10:00:00, Info CBS DPX progress: 42% staging package',
    '2026-12-27 10:01:00, Error CBS Failed to stage execution chain [HRESULT = 0x800f0816]'
)
$ctxCbs = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pCbs
Assert-True ($ctxCbs.LogsState.CbsErrorCount -ge 1) 'CBS.log detects Failed to stage execution chain and 0x800f0816'
Assert-True (@($ctxCbs.RootCauses | Where-Object { $_.Id -eq 'RC-CBS-CORRUPTION' }).Count -ge 1) '0x800f0816 triggers RC-CBS-CORRUPTION'

# 2. Active vs Historical Event Log failure distinction (Event 26 newer than Event 25 -> LOG-001 Info)
$pHist = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$pHist._State.Events['Microsoft-Windows-WindowsUpdateClient/Operational'] = @(
    [PSCustomObject]@{ TimeCreated = (Get-Date).AddDays(-3).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 25; Level = 'Error'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Message = 'Failed with 0x8024402f' },
    [PSCustomObject]@{ TimeCreated = (Get-Date).AddHours(-1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 26; Level = 'Information'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Message = 'Windows Update successfully found 2 updates.' }
)
$ctxHist = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; Checks = @('Logs') } -Providers $pHist
Assert-True ($ctxHist.LogsState.FailuresHistoricalOnly) 'Event 26 newer than Event 25 sets FailuresHistoricalOnly=true'
$log001 = $ctxHist.Checks | Where-Object { $_.CheckId -eq 'LOG-001' } | Select-Object -First 1
Assert-Equal $log001.Status 'Info' 'Historical-only Event Log failures downgrade LOG-001 to Info'

# 3. WUA COM Worker Timeout -> LOG-005 Critical + RC-WUCACHE-CORRUPT
$pWuaTo = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$pWuaTo._State.WuaHistoryOverride = {
    param($t)
    return [PSCustomObject]@{ Available = $false; TimedOut = $true; LastStage = 'QueryHistory'; LastSearchSuccessDate = ''; LastInstallSuccessDate = ''; History = @(); Error = 'WUA worker timed out after 90s (last stage: QueryHistory)' }
}
$ctxWuaTo = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pWuaTo
Assert-True ($ctxWuaTo.LogsState.WuaTimedOut) 'WUA timeout recorded on LogsState'
$log005 = $ctxWuaTo.Checks | Where-Object { $_.CheckId -eq 'LOG-005' } | Select-Object -First 1
Assert-Equal $log005.Status 'Critical' 'WUA COM hang produces LOG-005 Critical'
Assert-Contains $log005.Summary 'QueryHistory' 'LOG-005 reports LastStage from JSONL trace'
Assert-True (@($ctxWuaTo.RootCauses | Where-Object { $_.Id -eq 'RC-WUCACHE-CORRUPT' }).Count -ge 1) 'WUA timeout triggers RC-WUCACHE-CORRUPT'

# 4. Deduplicated WUA Install History + -OfflineSearch
$pOff = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$pOff._State.WuaHistoryOverride = {
    param($t)
    return [PSCustomObject]@{
        Available = $true; TimedOut = $false; LastStage = 'Done'
        LastSearchSuccessDate = (Get-Date).AddHours(-2).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        LastInstallSuccessDate = (Get-Date).AddDays(-1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        History = @(
            [PSCustomObject]@{ Date = '2026-12-27T10:00:00Z'; Operation = 1; ResultCode = 4; HResult = '0x80070643'; UpdateId = 'GUID-KB1'; Title = 'KB5000001' },
            [PSCustomObject]@{ Date = '2026-12-28T10:00:00Z'; Operation = 1; ResultCode = 2; HResult = '0x00000000'; UpdateId = 'GUID-KB1'; Title = 'KB5000001' }
        )
    }
}
$ctxOff = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; OfflineSearch = $true; Checks = @('Logs') } -Providers $pOff
Assert-Equal $ctxOff.LogsState.WuaInstallSummary.DistinctUpdates 1 'WUA install history deduplicates repeated UpdateId entries'
Assert-Equal $ctxOff.LogsState.WuaInstallSummary.LatestEntries[0].ResultCode 2 'Deduplicated WUA install summary keeps latest ResultCode'
$offChk = $ctxOff.Checks | Where-Object { $_.CheckId -eq 'LOG-OFFLINE-WUA' } | Select-Object -First 1
Assert-True ($null -ne $offChk -and $offChk.Status -eq 'Info') '-OfflineSearch emits LOG-OFFLINE-WUA Info'

# 5. DataStore reparse point warning + wuauserv non-zero Win32ExitCode
$pRep = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$pRep._State.DatastoreInfo.IsReparsePoint = $true
$pRep._State.Services['wuauserv'].Status = 'Stopped'
$pRep._State.Services['wuauserv'].Win32ExitCode = 1066
$pRep._State.Services['wuauserv'].ServiceSpecificExitCode = 2147942405
$ctxRep = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; Checks = @('Services', 'Storage') } -Providers $pRep
Assert-True ($ctxRep.StorageState.DatastoreReparsePoint) 'StorageState flags DatastoreReparsePoint'
$str002 = $ctxRep.Checks | Where-Object { $_.CheckId -eq 'STR-002' } | Select-Object -First 1
Assert-Equal $str002.Status 'Warning' 'Reparse point on DataStore triggers STR-002 Warning'
$svcExitChk = $ctxRep.Checks | Where-Object { $_.CheckId -eq 'SVC-001' } | Select-Object -First 1
Assert-Contains $svcExitChk.Summary 'Win32=1066' 'Stopped wuauserv with non-zero Win32ExitCode is surfaced in SVC-001'

# 6. Selective -Checks Proxy skips Storage/Services/Logs
$pSel = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$ctxSel = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; Checks = @('Proxy') } -Providers $pSel
Assert-True ($null -ne $ctxSel.ProxyState) 'Selective -Checks Proxy runs Proxy diagnostics'
Assert-True ($null -eq $ctxSel.StorageState) 'Selective -Checks Proxy skips Storage diagnostics'
Assert-True ($null -eq $ctxSel.LogsState) 'Selective -Checks Proxy skips Logs diagnostics'

# 7. REM-WUCACHE-RESET safety guards (TiWorker active & DataStore reparse point)
$tmpV12 = Join-Path ([System.IO.Path]::GetTempPath()) ('wut-v12-test-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
$null = New-Item -ItemType Directory -Path $tmpV12 -Force
try {
    $pTi = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
    $pTi._State.ActiveServicingProcesses = @([PSCustomObject]@{ Name = 'TiWorker'; Id = 4242 })
    $ctxTi = Invoke-WUTDiagnosticPipeline -Options @{ OutputPath = $tmpV12; ConsoleOnly = $true } -Providers $pTi
    Invoke-WUTRemediation -Context $ctxTi -RemediationIds @('REM-WUCACHE-RESET') -Force
    Assert-Equal $ctxTi.RemediationOutcomes[0].ActionTaken 'Failed' 'REM-WUCACHE-RESET refuses when TiWorker is active'
    Assert-Contains $ctxTi.RemediationOutcomes[0].Details 'TiWorker' 'Refusal mentions active TiWorker process'
    Assert-Equal @($pTi._State.Mutations | Where-Object { $_ -like 'RENAME:*' }).Count 0 'Zero renames performed when TiWorker is active'

    $pRp = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
    $pRp._State.DatastoreInfo.IsReparsePoint = $true
    $ctxRp = Invoke-WUTDiagnosticPipeline -Options @{ OutputPath = $tmpV12; ConsoleOnly = $true } -Providers $pRp
    Invoke-WUTRemediation -Context $ctxRp -RemediationIds @('REM-WUCACHE-RESET') -Force
    Assert-Equal $ctxRp.RemediationOutcomes[0].ActionTaken 'Failed' 'REM-WUCACHE-RESET refuses when DataStore is a reparse point'
    Assert-Contains $ctxRp.RemediationOutcomes[0].Details 'reparse point' 'Refusal mentions reparse point'

    # 8. REM-WINHTTP-BYPASS-WSUS executable netsh dump backup + hostname validation
    $pWsus = New-WUTMockScenarioProviders -Scenario 'WsusDualScanBypass'
    $ctxWsus = Invoke-WUTDiagnosticPipeline -Options @{ OutputPath = $tmpV12; ConsoleOnly = $true } -Providers $pWsus
    Invoke-WUTRemediation -Context $ctxWsus -RemediationIds @('REM-WINHTTP-BYPASS-WSUS') -Force
    Assert-Equal $ctxWsus.RemediationOutcomes[0].ActionTaken 'Applied' 'REM-WINHTTP-BYPASS-WSUS applies cleanly for valid WSUS host'
    Assert-Contains $ctxWsus.RemediationOutcomes[0].Details 'netsh -f' 'Outcome includes executable netsh -f rollback hint'
    $dumpFile = Join-Path $ctxWsus.RemediationOutcomes[0].BackupPath 'winhttp-before.netsh'
    Assert-True (Test-Path -LiteralPath $dumpFile -PathType Leaf) 'winhttp-before.netsh rollback file created'

    # Invalid WSUS hostname with quotes rejected before invoking netsh set proxy
    $pBadHost = New-WUTMockScenarioProviders -Scenario 'WsusDualScanBypass'
    $ctxBadHost = Invoke-WUTDiagnosticPipeline -Options @{ OutputPath = $tmpV12; ConsoleOnly = $true } -Providers $pBadHost
    $ctxBadHost.PolicyState.WsusHost = 'bad"host;whoami'
    Invoke-WUTRemediation -Context $ctxBadHost -RemediationIds @('REM-WINHTTP-BYPASS-WSUS') -Force
    Assert-Equal $ctxBadHost.RemediationOutcomes[0].ActionTaken 'Failed' 'REM-WINHTTP-BYPASS-WSUS rejects unsafe characters in WSUS host'
    Assert-Contains $ctxBadHost.RemediationOutcomes[0].Details 'Unsafe characters' 'Validation error explains rejected characters'

    # 9. Direct Server Comparison (-CompareWith) between HealthyMU2022 and Proxy407System
    $pGood = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
    $ctxGood = Invoke-WUTDiagnosticPipeline -Options @{ OutputPath = $tmpV12 } -Providers $pGood
    $goodJson = Join-Path $tmpV12 'working-report.json'
    $null = Write-WUTJsonReport -Context $ctxGood -FilePath $goodJson

    $pBroken = New-WUTMockScenarioProviders -Scenario 'Proxy407System'
    $ctxBroken = Invoke-WUTDiagnosticPipeline -Options @{ OutputPath = $tmpV12; CompareWith = $goodJson } -Providers $pBroken
    Assert-True ($null -ne $ctxBroken.ComparisonReport) '-CompareWith populates ComparisonReport'
    Assert-Equal $ctxBroken.ComparisonReport.WorkingHostname 'SRV-APP-01' 'ComparisonReport records working hostname'
    Assert-True ($ctxBroken.ComparisonReport.TotalDifferences -gt 0) "ComparisonReport detects differences ($($ctxBroken.ComparisonReport.TotalDifferences))"
    Assert-True ($ctxBroken.ComparisonReport.CriticalDifferences -gt 0) "ComparisonReport flags Critical/High differences ($($ctxBroken.ComparisonReport.CriticalDifferences))"
    Assert-True ($ctxBroken.ComparisonReport.EndpointDeltas.Count -gt 0) 'ComparisonReport detects endpoint regressions'
    Assert-True ($ctxBroken.ComparisonReport.CheckDeltas.Count -gt 0) 'ComparisonReport detects check regressions'
    $cmpChk = $ctxBroken.Checks | Where-Object { $_.CheckId -eq 'CMP-001' } | Select-Object -First 1
    Assert-True ($null -ne $cmpChk -and $cmpChk.Status -eq 'Fail') 'CMP-001 check emitted with Fail when Critical/High diffs exist'

    # Verify HTML Server Comparison tab & JSON payload include ComparisonReport
    $files = Write-WUTAllReports -Context $ctxBroken
    $htmlText = Get-Content -LiteralPath $files['HTML'] -Raw -Encoding UTF8
    Assert-Contains $htmlText 'data-tab="comparison"' 'HTML report contains Server Comparison tab button'
    Assert-Contains $htmlText 'Working Server Baseline:' 'HTML report renders ComparisonReport details'
    $jsonObj = (Get-Content -LiteralPath $files['JSON'] -Raw -Encoding UTF8) | ConvertFrom-Json
    Assert-True ($null -ne $jsonObj.ComparisonReport) 'JSON report persists ComparisonReport'
    Assert-Equal $jsonObj.ComparisonReport.WorkingHostname 'SRV-APP-01' 'JSON ComparisonReport has WorkingHostname'
} finally {
    Remove-Item -LiteralPath $tmpV12 -Recurse -Force -ErrorAction SilentlyContinue
}
