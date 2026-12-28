# Unit Tests: Root-Cause Correlator Rules, Ranking, Escalation, and Exit Codes

# Proxy 407 + SYSTEM probe -> RC-PROXY-407 Critical + Escalation
$p407 = New-WUTMockScenarioProviders -Scenario 'Proxy407System'
$c407 = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; TestAsSystem = $true } -Providers $p407
$rc407 = $c407.RootCauses | Where-Object { $_.Id -eq 'RC-PROXY-407' }
Assert-True ($null -ne $rc407) 'RC-PROXY-407 detected'
Assert-Equal $rc407.Severity 'Critical' 'RC-PROXY-407 severity is Critical'
Assert-True ($rc407.RequiresExternalTeam) 'RC-PROXY-407 requires external network team'
Assert-True ($null -ne $c407.NetworkEscalation) 'NetworkEscalation object generated for 407'
Assert-Equal $c407.ExitCode 2 'ExitCode is 2 for Critical findings'

# SSL MITM untrusted -> RC-PROXY-SSL-MITM
$pMitm = New-WUTMockScenarioProviders -Scenario 'SslMitmUntrusted'
$cMitm = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pMitm
Assert-True ($null -ne ($cMitm.RootCauses | Where-Object { $_.Id -eq 'RC-PROXY-SSL-MITM' })) 'RC-PROXY-SSL-MITM detected'
Assert-Contains ($cMitm.RootCauses[0].Title) 'Zscaler' 'Identifies Zscaler MITM vendor'

# Mismatch + Range strip -> RC-PROXY-CDN-BLOCK & RC-PROXY-MISMATCH
$pRng = New-WUTMockScenarioProviders -Scenario 'MismatchRangeAB'
$cRng = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; TestProxy = 'http://good-proxy.corp.fabrikam.local:8080' } -Providers $pRng
Assert-True ($null -ne ($cRng.RootCauses | Where-Object { $_.Id -eq 'RC-PROXY-CDN-BLOCK' })) 'RC-PROXY-CDN-BLOCK detected'
Assert-True ($null -ne ($cRng.RootCauses | Where-Object { $_.Id -eq 'RC-PROXY-MISMATCH' })) 'RC-PROXY-MISMATCH detected'

# WSUS Dual-Scan + Bypass + HTTP 500 -> 3 distinct correlated root causes
$pWsus = New-WUTMockScenarioProviders -Scenario 'WsusDualScanBypass'
$cWsus = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pWsus
Assert-True ($null -ne ($cWsus.RootCauses | Where-Object { $_.Id -eq 'RC-WSUS-DUALSCAN-CONFLICT' })) 'RC-WSUS-DUALSCAN-CONFLICT detected'
Assert-True ($null -ne ($cWsus.RootCauses | Where-Object { $_.Id -eq 'RC-PROXY-BYPASS-WSUS' })) 'RC-PROXY-BYPASS-WSUS detected'
Assert-True ($null -ne ($cWsus.RootCauses | Where-Object { $_.Id -eq 'RC-WSUS-UNREACHABLE' })) 'RC-WSUS-UNREACHABLE detected'

# Legacy Server 2012 R2 -> TLS 1.2 + SHA-2 + Clock Skew
$p2012 = New-WUTMockScenarioProviders -Scenario 'Legacy2012R2TlsSha2'
$c2012 = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $p2012
Assert-True ($null -ne ($c2012.RootCauses | Where-Object { $_.Id -eq 'RC-LEGACY-TLS12' })) 'RC-LEGACY-TLS12 detected'
Assert-True ($null -ne ($c2012.RootCauses | Where-Object { $_.Id -eq 'RC-LEGACY-SHA2' })) 'RC-LEGACY-SHA2 detected'
Assert-True ($null -ne ($c2012.RootCauses | Where-Object { $_.Id -eq 'RC-CLOCK-SKEW' })) 'RC-CLOCK-SKEW detected'

# Storage / Servicing Nightmare
$pNight = New-WUTMockScenarioProviders -Scenario 'StorageServicingNightmare'
$cNight = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true } -Providers $pNight
Assert-True ($null -ne ($cNight.RootCauses | Where-Object { $_.Id -eq 'RC-STORAGE-DISK-WINRE' })) 'RC-STORAGE-DISK-WINRE detected'
Assert-True ($null -ne ($cNight.RootCauses | Where-Object { $_.Id -eq 'RC-CBS-CORRUPTION' })) 'RC-CBS-CORRUPTION detected'
Assert-True ($null -ne ($cNight.RootCauses | Where-Object { $_.Id -eq 'RC-SERVICES-BROKEN' })) 'RC-SERVICES-BROKEN detected'
Assert-True ($null -ne ($cNight.RootCauses | Where-Object { $_.Id -eq 'RC-BITS-STUCK' })) 'RC-BITS-STUCK detected'
Assert-True ($null -ne ($cNight.RootCauses | Where-Object { $_.Id -eq 'RC-PENDING-REBOOT' })) 'RC-PENDING-REBOOT detected'

# Verify ranking invariant (Critical before High before Medium before Low)
$sevMap = @{ 'Critical' = 4; 'High' = 3; 'Medium' = 2; 'Low' = 1 }
$prevWeight = 99
$orderedOk = $true
foreach ($rc in $cNight.RootCauses) {
    $w = $sevMap[$rc.Severity]
    if ($w -gt $prevWeight) { $orderedOk = $false }
    $prevWeight = $w
}
Assert-True $orderedOk 'Root causes sorted by severity descending'
