# Unit Tests: Tiered Remediation Engine (Elevation Guard, WhatIf, Backups, Audit Log, Verify, ExitCode 3)

$tmpOut = Join-Path ([System.IO.Path]::GetTempPath()) ('wut-rem-test-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
$null = New-Item -ItemType Directory -Path (Join-Path $tmpOut 'Reports') -Force

try {
    # 1. Elevation guard refuses non-elevated mutation
    $pNon = New-WUTMockScenarioProviders -Scenario 'NonElevatedDrift'
    $cNon = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; OutputPath = (Join-Path $tmpOut 'Reports') } -Providers $pNon
    Invoke-WUTRemediation -Context $cNon -RemediationIds @('REM-SVC-REPAIR') -Force
    Assert-Equal $pNon._State.Mutations.Count 0 'Non-elevated remediation performs zero mutations'
    Assert-Equal $cNon.RemediationOutcomes[0].ActionTaken 'Skipped' 'Non-elevated remediation records Skipped outcome'

    # 2. -WhatIf performs ZERO mutations
    $pNight = New-WUTMockScenarioProviders -Scenario 'StorageServicingNightmare'
    $cWhatIf = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; OutputPath = (Join-Path $tmpOut 'Reports') } -Providers $pNight
    $mutBeforeWhatIf = $pNight._State.Mutations.Count
    Invoke-WUTRemediation -Context $cWhatIf -WhatIfMode
    Assert-Equal $pNight._State.Mutations.Count $mutBeforeWhatIf '-WhatIf guarantees zero system mutations'
    Assert-True ((@($cWhatIf.RemediationOutcomes | Where-Object { $_.ActionTaken -eq 'WhatIf' }).Count) -gt 0) '-WhatIf records preview outcomes'

    # 3. AutoApproveLowRisk executes Low-risk fixes only, skips Medium/High, creates backup + audit log, verifies, sets exit code 3
    $pFix = New-WUTMockScenarioProviders -Scenario 'StorageServicingNightmare'
    $cFix = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; OutputPath = (Join-Path $tmpOut 'Reports') } -Providers $pFix
    Invoke-WUTRemediation -Context $cFix -AutoApproveLowRisk
    $appliedLow = @($cFix.RemediationOutcomes | Where-Object { $_.ActionTaken -eq 'Applied' })
    $skippedHigh = @($cFix.RemediationOutcomes | Where-Object { $_.ActionTaken -eq 'Skipped' -and $_.RiskTier -in @('Medium', 'High') })
    Assert-True ($appliedLow.Count -ge 2) 'AutoApproveLowRisk applied Low-risk actions (REM-SVC-REPAIR, REM-BITS-CLEAR)'
    Assert-True ($skippedHigh.Count -ge 1) 'AutoApproveLowRisk skipped Medium/High-risk actions'
    Assert-Equal $cFix.ExitCode 3 'Applied remediation sets exit code 3'
    Assert-True ($null -ne ($appliedLow | Where-Object { $_.Id -eq 'REM-SVC-REPAIR' -and $_.Verified -eq $true })) 'REM-SVC-REPAIR verified post-fix'
    Assert-True ($null -ne ($appliedLow | Where-Object { $_.Id -eq 'REM-BITS-CLEAR' -and $_.Verified -eq $true })) 'REM-BITS-CLEAR verified post-fix'
    $bkpDir = $appliedLow[0].BackupPath
    Assert-True (Test-Path -LiteralPath (Join-Path $bkpDir 'remediation-audit.json')) 'remediation-audit.json created'
    Assert-True (Test-Path -LiteralPath (Join-Path $bkpDir 'remediation-audit.log')) 'remediation-audit.log created'

    # 4. High-risk explicit remediation sets RebootRecommended=true without calling shutdown/reboot
    $p2012 = New-WUTMockScenarioProviders -Scenario 'Legacy2012R2TlsSha2'
    $c2012 = Invoke-WUTDiagnosticPipeline -Options @{ ConsoleOnly = $true; OutputPath = (Join-Path $tmpOut 'Reports') } -Providers $p2012
    Invoke-WUTRemediation -Context $c2012 -RemediationIds @('REM-TLS12-ENABLE') -Force
    $tlsOut = $c2012.RemediationOutcomes | Where-Object { $_.Id -eq 'REM-TLS12-ENABLE' } | Select-Object -First 1
    Assert-Equal $tlsOut.ActionTaken 'Applied' 'REM-TLS12-ENABLE applied with -Force'
    Assert-True $tlsOut.RebootRecommended 'REM-TLS12-ENABLE flags RebootRecommended=true'
    Assert-True $tlsOut.Verified 'REM-TLS12-ENABLE verified TLS 1.2 key'
    $singleAuditRaw = (Get-Content -LiteralPath (Join-Path $tlsOut.BackupPath 'remediation-audit.json') -Raw -Encoding UTF8).TrimStart()
    Assert-True ($singleAuditRaw.StartsWith('[')) 'remediation-audit.json is always a JSON array even for a single outcome'
    $rebootCalls = @($p2012._State.Mutations | Where-Object { $_ -match '(?i)shutdown|restart-computer|reboot' })
    Assert-Equal $rebootCalls.Count 0 'Remediation NEVER initiates a reboot'
} finally {
    Remove-Item -LiteralPath $tmpOut -Recurse -Force -ErrorAction SilentlyContinue
}
