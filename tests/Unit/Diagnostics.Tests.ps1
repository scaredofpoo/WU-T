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

# 7. Dead-Proxy Pre-Flight Short-Circuit (probed only ONCE instead of 7x!)
$pDead = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$pDead._State.WinHttp = [PSCustomObject]@{ NetshOutput = 'Proxy: dead.corp:8080'; NetshExit = 0; Parsed = $true; AccessType = 'PROXY'; ProxyServer = 'http://dead.corp:8080'; BypassList = ''; AutoConfig = ''; AutoDetect = $false }
$deadCounter = @{ Count = 0 }
$pDead['InvokeEndpointProbe'] = ({
    param($Profile, $EndpointName, $Url, $Purpose, $ProxyUrl, $CheckRange)
    $deadCounter.Count++
    return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed $ProxyUrl -DnsResolved $false -TcpConnected $false -LatencyMs 15 -Status 'Critical' -ErrorDetail 'TCP connect refused')
}).GetNewClosure()
$ctxDead = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pDead
Assert-Equal $deadCounter.Count 1 'Dead proxy short-circuits remaining endpoints after first failure'
Assert-True ((@($ctxDead.EndpointResults | Where-Object { $_.ErrorDetail -like 'Short-circuited:*' }).Count) -ge 5) 'Remaining endpoints marked short-circuited'

# 8. Non-MITM invalid TLS certificate (e.g. internal HTTPS WSUS expired cert) triggers NET-002 Critical + RC-TLS-CERT-INVALID
$pTlsBad = New-WUTMockScenarioProviders -Scenario 'HealthyWSUS2019'
$pTlsBad['InvokeEndpointProbe'] = {
    param($Profile, $EndpointName, $Url, $Purpose, $ProxyUrl, $CheckRange)
    if ($EndpointName -like 'WSUS*') {
        return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'DIRECT' -DnsResolved $true -TcpConnected $true -HttpStatus 200 -TlsProtocol 'Tls12' -CertIssuer 'CN=Corp Internal CA' -CertValid $false -SslInspectionDetected $false -LatencyMs 18 -Status 'Critical' -ErrorDetail 'TLS certificate validation errors: RemoteCertificateNameMismatch')
    }
    return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'DIRECT' -DnsResolved $true -TcpConnected $true -HttpStatus $(if ($CheckRange) { 206 } else { 200 }) -RangeSupported $(if ($CheckRange) { $true } else { $null }) -TlsProtocol 'Tls12' -CertIssuer 'CN=Microsoft Azure TLS Issuing CA 01' -CertValid $true -LatencyMs 20 -Status 'Pass')
}
$ctxTlsBad = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pTlsBad
Assert-True ($null -ne ($ctxTlsBad.Checks | Where-Object { $_.CheckId -eq 'NET-002' -and $_.Status -eq 'Critical' })) 'Non-MITM invalid TLS cert triggers NET-002 Critical'
Assert-True ($null -ne ($ctxTlsBad.RootCauses | Where-Object { $_.Id -eq 'RC-TLS-CERT-INVALID' })) 'RC-TLS-CERT-INVALID correlated for non-MITM bad cert'

# 9. GetPacContent parses real PAC body
$pPac = New-WUTMockScenarioProviders -Scenario 'HealthyMU2022'
$pPac._State.WinHttp = [PSCustomObject]@{ NetshOutput = 'PAC'; NetshExit = 0; Parsed = $true; AccessType = 'PAC'; ProxyServer = ''; BypassList = ''; AutoConfig = 'http://pac.corp.local/proxy.pac'; AutoDetect = $false }
$pPac['GetPacContent'] = { param($Url, $TimeoutSeconds, $MaxBytes) return [PSCustomObject]@{ Reachable = $true; HttpStatus = 200; Body = 'function FindProxyForURL(u,h){ return "PROXY pacproxy01.corp.local:8080; DIRECT"; }'; Error = '' } }
$ctxPac = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pPac
Assert-True ($ctxPac.ProxyState.PacProxies -contains 'pacproxy01.corp.local:8080') 'GetPacContent extracts proxy host from PAC body'

# 10. Cached GetHotFixes called ONCE & preserves >25 hotfixes including 2012 R2 KB4474419/KB4490628
$pHf = New-WUTMockScenarioProviders -Scenario 'Legacy2012R2TlsSha2'
$hfCounter = @{ Count = 0 }
$manyHfs = @()
for ($i = 1; $i -le 30; $i++) {
    $manyHfs += [PSCustomObject]@{ HotFixID = "KB50000$i"; Description = 'Update'; InstalledOn = (Get-Date).AddDays(-$i) }
}
$manyHfs += [PSCustomObject]@{ HotFixID = 'KB4474419'; Description = 'SHA-2'; InstalledOn = (Get-Date).AddYears(-6) }
$manyHfs += [PSCustomObject]@{ HotFixID = 'KB4490628'; Description = 'SSU'; InstalledOn = (Get-Date).AddYears(-6) }
$pHf['GetHotFixes'] = ({ $hfCounter.Count++; return $manyHfs }).GetNewClosure()
$ctxHf = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pHf
Assert-Equal $hfCounter.Count 1 'GetHotFixes queried exactly ONCE via cache'
Assert-True ($null -ne ($ctxHf.Checks | Where-Object { $_.CheckId -eq 'SYS-004' -and $_.Status -eq 'Pass' })) '2012 R2 SHA-2 KBs found beyond 25-hotfix mark'
