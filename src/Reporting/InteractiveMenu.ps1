# WU-T Windows Server Core Compatible Guided Interactive Console Menu

function Start-WUTInteractiveMenu {
    param([Parameter(Mandatory = $true)][object]$Context)

    $lastCtx = $Context
    $done = $false

    while (-not $done) {
        Write-Host ''
        Write-Host '=========================================================================' -ForegroundColor Cyan
        Write-Host "  WU-T Interactive Troubleshooting Menu  |  $($lastCtx.Hostname)" -ForegroundColor Cyan
        Write-Host '=========================================================================' -ForegroundColor Cyan
        Write-Host "  Current Status: $($lastCtx.OverallStatus) | Root Causes: $($lastCtx.RootCauses.Count) | Mode: $($lastCtx.DetectedMode)"
        Write-Host '-------------------------------------------------------------------------' -ForegroundColor DarkGray
        Write-Host '  1. Run Fast Production-Safe Diagnosis (Read-Only)'
        Write-Host '  2. Run Deep Diagnosis (DISM ScanHealth + WUA Probe + ETL Merge)'
        Write-Host '  3. Run Proxy A/B Comparison Tester (Alternate Proxy / Direct)'
        Write-Host '  4. Run NT AUTHORITY\SYSTEM Proxy Probe (Admin only)'
        Write-Host '  5. Run Offline Cached Update Search (WUA Local DB)'
        Write-Host '  6. Compare Against a Working Server (report.json)'
        Write-Host '  7. View Ranked Root Causes & Decoded Errors'
        Write-Host '  8. Launch Guided Tiered Remediation Wizard (with WhatIf preview)'
        Write-Host '  9. Generate / View Network Team Escalation Brief'
        Write-Host ' 10. Export Diagnostic Support Bundle (.zip)'
        Write-Host ' 11. Exit'
        Write-Host '-------------------------------------------------------------------------' -ForegroundColor DarkGray

        $choice = Read-Host 'Select an option [1-11]'
        if ($null -eq $choice) { $choice = '11' }
        switch ($choice.Trim()) {
            '1' {
                $opts = @{
                    Deep              = $false
                    OfflineSearch     = $false
                    Checks            = $lastCtx.Options.Checks
                    CompareWith       = $lastCtx.Options.CompareWith
                    WuaTimeoutSeconds = $lastCtx.Options.WuaTimeoutSeconds
                    TestProxy         = $lastCtx.Options.TestProxyRaw
                    TestDirect        = $lastCtx.Options.TestDirect
                    TestAsSystem      = $false
                    ConsoleOnly       = $lastCtx.Options.ConsoleOnly
                    Redact            = $lastCtx.Options.Redact
                    ConfigPath        = $lastCtx.Options.ConfigPath
                    OutputPath        = $lastCtx.Options.OutputPath
                }
                $lastCtx = Invoke-WUTDiagnosticPipeline -Options $opts -Providers $lastCtx.Providers
                Write-WUTConsoleReport -Context $lastCtx
            }
            '2' {
                $opts = @{
                    Deep              = $true
                    OfflineSearch     = $true
                    Checks            = $lastCtx.Options.Checks
                    CompareWith       = $lastCtx.Options.CompareWith
                    WuaTimeoutSeconds = $lastCtx.Options.WuaTimeoutSeconds
                    TestProxy         = $lastCtx.Options.TestProxyRaw
                    TestDirect        = $lastCtx.Options.TestDirect
                    TestAsSystem      = $lastCtx.Options.TestAsSystem
                    ConsoleOnly       = $lastCtx.Options.ConsoleOnly
                    Redact            = $lastCtx.Options.Redact
                    ConfigPath        = $lastCtx.Options.ConfigPath
                    OutputPath        = $lastCtx.Options.OutputPath
                }
                $lastCtx = Invoke-WUTDiagnosticPipeline -Options $opts -Providers $lastCtx.Providers
                Write-WUTConsoleReport -Context $lastCtx
            }
            '3' {
                $pUrl = Read-Host 'Enter alternate proxy URL (e.g. http://proxy2.corp:8080) or leave blank to skip'
                if ($null -eq $pUrl) { $pUrl = '' }
                $dAns = Read-Host 'Also test DIRECT (no proxy)? [Y/N]'
                $opts = @{
                    Deep              = $false
                    CompareWith       = $lastCtx.Options.CompareWith
                    WuaTimeoutSeconds = $lastCtx.Options.WuaTimeoutSeconds
                    TestProxy         = $pUrl.Trim()
                    TestDirect        = ($dAns -match '^(?i)y')
                    TestAsSystem      = $false
                    ConsoleOnly       = $lastCtx.Options.ConsoleOnly
                    Redact            = $lastCtx.Options.Redact
                    ConfigPath        = $lastCtx.Options.ConfigPath
                    OutputPath        = $lastCtx.Options.OutputPath
                }
                $lastCtx = Invoke-WUTDiagnosticPipeline -Options $opts -Providers $lastCtx.Providers
                Write-WUTConsoleReport -Context $lastCtx
            }
            '4' {
                if (-not $lastCtx.IsElevated) {
                    Write-Host '  [WARN] -TestAsSystem requires Administrator elevation.' -ForegroundColor Yellow
                } else {
                    $opts = @{
                        Deep              = $false
                        CompareWith       = $lastCtx.Options.CompareWith
                        WuaTimeoutSeconds = $lastCtx.Options.WuaTimeoutSeconds
                        TestProxy         = $lastCtx.Options.TestProxyRaw
                        TestDirect        = $lastCtx.Options.TestDirect
                        TestAsSystem      = $true
                        ConsoleOnly       = $lastCtx.Options.ConsoleOnly
                        Redact            = $lastCtx.Options.Redact
                        ConfigPath        = $lastCtx.Options.ConfigPath
                        OutputPath        = $lastCtx.Options.OutputPath
                    }
                    $lastCtx = Invoke-WUTDiagnosticPipeline -Options $opts -Providers $lastCtx.Providers
                    Write-WUTConsoleReport -Context $lastCtx
                }
            }
            '5' {
                $opts = @{
                    Deep              = $false
                    OfflineSearch     = $true
                    Checks            = @('Logs')
                    WuaTimeoutSeconds = $lastCtx.Options.WuaTimeoutSeconds
                    ConsoleOnly       = $lastCtx.Options.ConsoleOnly
                    Redact            = $lastCtx.Options.Redact
                    ConfigPath        = $lastCtx.Options.ConfigPath
                    OutputPath        = $lastCtx.Options.OutputPath
                }
                $lastCtx = Invoke-WUTDiagnosticPipeline -Options $opts -Providers $lastCtx.Providers
                Write-WUTConsoleReport -Context $lastCtx
            }
            '6' {
                $cmpPath = Read-Host 'Enter path to working server report.json'
                if ($null -eq $cmpPath -or [string]::IsNullOrWhiteSpace($cmpPath)) {
                    Write-Host '  [WARN] No path provided.' -ForegroundColor Yellow
                } else {
                    try {
                        $lastCtx.Options.CompareWith = $cmpPath.Trim()
                        Invoke-WUTServerComparison -Context $lastCtx
                        Write-WUTConsoleReport -Context $lastCtx
                    } catch {
                        Write-Host ("  [FAIL] Comparison failed: " + $_.Exception.Message) -ForegroundColor Red
                    }
                }
            }
            '7' {
                Write-WUTConsoleReport -Context $lastCtx
                if ($lastCtx.LogsState -and $lastCtx.LogsState.DecodedErrors.Count -gt 0) {
                    Write-Host 'DECODED ERROR CODES:' -ForegroundColor White
                    foreach ($d in $lastCtx.LogsState.DecodedErrors) {
                        Write-Host ("  {0} (x{1}) [{2}] {3} - {4}" -f $d.Code, $d.Count, $d.Symbol, $d.Category, $d.Description) -ForegroundColor Gray
                    }
                }
            }
            '8' {
                $previewAns = Read-Host 'Preview with -WhatIf dry-run first? [Y/N]'
                if ($previewAns -match '^(?i)y') {
                    Invoke-WUTRemediation -Context $lastCtx -WhatIfMode
                    Write-WUTConsoleReport -Context $lastCtx
                }
                $applyAns = Read-Host 'Run interactive remediation prompts now? [Y/N]'
                if ($applyAns -match '^(?i)y') {
                    Invoke-WUTRemediation -Context $lastCtx -InteractivePrompt
                    Write-WUTConsoleReport -Context $lastCtx
                }
            }
            '9' {
                $md = New-WUTNetworkEscalationMarkdown -Context $lastCtx
                if ([string]::IsNullOrEmpty($md)) {
                    Write-Host '  [PASS] No external network/proxy/firewall/WSUS escalation required.' -ForegroundColor Green
                } else {
                    Write-Host ''
                    Write-Host $md
                }
            }
            '10' {
                if (-not $lastCtx.ReportDirectory -or -not (Test-Path -LiteralPath $lastCtx.ReportDirectory)) {
                    $null = Write-WUTAllReports -Context $lastCtx
                }
                $zip = Export-WUTSupportBundle -Context $lastCtx -ReportDir $lastCtx.ReportDirectory
                $lastCtx.ReportFiles['Bundle'] = $zip
                Write-Host "  [PASS] Support bundle created: $zip" -ForegroundColor Green
            }
            '11' {
                $done = $true
            }
            default {
                Write-Host '  Invalid selection. Enter a number from 1 to 11.' -ForegroundColor Yellow
            }
        }
    }

    return $lastCtx
}
