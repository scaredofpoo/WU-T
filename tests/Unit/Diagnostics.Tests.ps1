# Unit Tests: All 7 Diagnostic Modules across Mock Server Scenarios

# 1. Healthy Direct-to-MU Server 2022
$pHealthy = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$ctxHealthy = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pHealthy
Assert-Equal $ctxHealthy.DetectedMode 'Direct-to-Microsoft' 'Healthy2022 mode detected'
Assert-Equal $ctxHealthy.OverallStatus 'Healthy' 'Healthy2022 status is Healthy'
Assert-Equal $ctxHealthy.ExitCode 0 'Healthy2022 exit code is 0'

# 2. Healthy WSUS Server 2019
$pWsus = New-WUTMockScenarioProviders -Scenario 'HealthyWSUS2019'
$ctxWsus = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pWsus
Assert-Equal $ctxWsus.DetectedMode 'WSUS' 'HealthyWSUS2019 mode detected'
Assert-Equal $ctxWsus.OverallStatus 'Healthy' 'HealthyWSUS2019 status is Healthy'

# 3. Proxy 407 + -TestAsSystem + credential scrubbing
$p407 = New-WUTMockScenarioProviders -Scenario 'Proxy407System'
$ctx407 = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; TestAsSystem = $true } -Providers $p407
$sysEps = @($ctx407.EndpointResults | Where-Object { $_.Profile -eq 'System' })
Assert-True ($sysEps.Count -gt 0) '-TestAsSystem produced System profile endpoint results'
Assert-NotContains $ctx407.ProxyState.WinHttpProxy 'SuperSecretPass' 'WinHTTP proxy password scrubbed immediately'
Assert-True ($null -ne ($ctx407.Checks | Where-Object { $_.CheckId -eq 'NET-SYS' -and $_.Status -eq 'Critical' })) 'NET-SYS flagged Critical on 407'

# 4. Mismatch + Range strip + A/B -TestProxy / -TestDirect
$pAB = New-WUTMockScenarioProviders -Scenario 'MismatchRangeAB'
$ctxAB = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; TestProxy = 'http://good-proxy.corp.fabrikam.local:8080'; TestDirect = $true } -Providers $pAB
Assert-True ((@($ctxAB.EndpointResults | Where-Object { $_.Profile -eq 'TestProxy' }).Count) -gt 0) '-TestProxy populated A/B results'
Assert-True ((@($ctxAB.EndpointResults | Where-Object { $_.Profile -eq 'TestDirect' }).Count) -gt 0) '-TestDirect populated A/B results'
Assert-True ($null -ne ($ctxAB.Checks | Where-Object { $_.CheckId -eq 'PRX-002' -and $_.Status -eq 'Fail' })) 'PRX-002 detects WinHTTP vs WinINET mismatch'
Assert-True ($null -ne ($ctxAB.Checks | Where-Object { $_.CheckId -eq 'NET-003' -and $_.Status -eq 'Critical' })) 'NET-003 detects stripped HTTP 206 Range'

# 5. Legacy Windows Server 2012 R2 + TLS 1.2 + SHA-2 + legacy log + Deep mode
$p2012 = New-WUTMockScenarioProviders -Scenario 'Legacy2012R2TlsSha2'
$ctx2012 = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; Deep = $true } -Providers $p2012
Assert-True ($null -ne ($ctx2012.Checks | Where-Object { $_.CheckId -eq 'SYS-003' -and $_.Status -eq 'Critical' })) '2012 R2 TLS 1.2 gap detected'
Assert-True ($null -ne ($ctx2012.Checks | Where-Object { $_.CheckId -eq 'SYS-004' -and $_.Status -eq 'Critical' })) '2012 R2 missing SHA-2 KB4474419/KB4490628 detected'
Assert-True ($null -ne ($ctx2012.Checks | Where-Object { $_.CheckId -eq 'SYS-005' -and $_.Status -eq 'Critical' })) 'Clock skew >5 min detected'
Assert-True ($null -ne ($ctx2012.Checks | Where-Object { $_.CheckId -eq 'LOG-DEEP-WUA' -and $_.Status -eq 'Pass' })) '-Deep ran live WUA search probe'
Assert-True ($null -ne ($ctx2012.Checks | Where-Object { $_.CheckId -eq 'LOG-004' })) 'Legacy WindowsUpdate.log parsed'

# 6. Non-Elevated Degraded Mode + Baseline Drift (-ConfigPath)
$pDrift = New-WUTMockScenarioProviders -Scenario 'NonElevatedDrift'
$cfgPath = Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'config/baseline.example.json'
$ctxDrift = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; ConfigPath = $cfgPath } -Providers $pDrift
Assert-True ($null -ne ($ctxDrift.Checks | Where-Object { $_.CheckId -eq 'PRX-003' -and $_.Status -eq 'Skipped' })) 'Non-elevated skips HKU\.DEFAULT'
Assert-True ($null -ne ($ctxDrift.Checks | Where-Object { $_.CheckId -eq 'STR-005' -and $_.Status -eq 'Skipped' })) 'Non-elevated skips DISM'
Assert-True ($null -ne ($ctxDrift.Checks | Where-Object { $_.CheckId -eq 'PRX-008' -and $_.Status -eq 'Warning' })) 'Baseline proxy drift detected'
Assert-True ($null -ne ($ctxDrift.Checks | Where-Object { $_.CheckId -eq 'POL-006' -and $_.Status -eq 'Warning' })) 'Baseline policy/WSUS drift detected'
