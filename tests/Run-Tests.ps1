# WU-T Lightweight Zero-Dependency Automated Test Runner

$ErrorActionPreference = 'Stop'

$script:WUTTestStats = @{ Passed = 0; Failed = 0; Failures = New-Object System.Collections.Generic.List[string] }

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if ($Condition) {
        $script:WUTTestStats.Passed++
    } else {
        $script:WUTTestStats.Failed++
        $script:WUTTestStats.Failures.Add("FAIL: $Message")
        Write-Host "  [FAIL] $Message" -ForegroundColor Red
    }
}

function Assert-Equal {
    param($Actual, $Expected, [string]$Message)
    if ($Actual -eq $Expected) {
        $script:WUTTestStats.Passed++
    } else {
        $script:WUTTestStats.Failed++
        $detail = "FAIL: $Message (Expected='$Expected', Actual='$Actual')"
        $script:WUTTestStats.Failures.Add($detail)
        Write-Host "  [FAIL] $detail" -ForegroundColor Red
    }
}

function Assert-Contains {
    param([string]$Text, [string]$Substring, [string]$Message)
    if ($null -ne $Text -and $Text.Contains($Substring)) {
        $script:WUTTestStats.Passed++
    } else {
        $script:WUTTestStats.Failed++
        $script:WUTTestStats.Failures.Add("FAIL: $Message (missing '$Substring')")
        Write-Host "  [FAIL] $Message (missing '$Substring')" -ForegroundColor Red
    }
}

function Assert-NotContains {
    param([string]$Text, [string]$Substring, [string]$Message)
    if ($null -eq $Text -or -not $Text.Contains($Substring)) {
        $script:WUTTestStats.Passed++
    } else {
        $script:WUTTestStats.Failed++
        $script:WUTTestStats.Failures.Add("FAIL: $Message (unexpected '$Substring')")
        Write-Host "  [FAIL] $Message (unexpected '$Substring')" -ForegroundColor Red
    }
}

$repoRoot = Split-Path -Parent $PSScriptRoot
$srcDir = Join-Path $repoRoot 'src'

# Load all source modules (same order as Entrypoint/Bundler)
$modules = @(
    'Core/Models.ps1',
    'Core/ErrorCatalog.ps1',
    'Core/Context.ps1',
    'Core/Providers.ps1',
    'Diagnostics/01-SystemAndOS.ps1',
    'Diagnostics/02-PolicyAndWSUS.ps1',
    'Diagnostics/03-ProxyAndNetwork.ps1',
    'Diagnostics/04-EndpointAndTLS.ps1',
    'Diagnostics/05-ServicesAndBITS.ps1',
    'Diagnostics/06-StorageAndServicing.ps1',
    'Diagnostics/07-LogsAndHistory.ps1',
    'Analysis/Correlator.ps1',
    'Remediation/Remediator.ps1',
    'Reporting/ConsoleReporter.ps1',
    'Reporting/JsonAndBundleReporter.ps1',
    'Reporting/HtmlReporter.ps1',
    'Reporting/InteractiveMenu.ps1'
)
foreach ($m in $modules) {
    . (Join-Path $srcDir $m)
}

function Invoke-WUTDiagnosticPipeline {
    param([hashtable]$Options = @{}, [hashtable]$Providers = $null)
    $ctx = New-WUTContext -Options $Options -Providers $Providers
    Invoke-WUTDiagSystemAndOS -Context $ctx
    Invoke-WUTDiagPolicyAndWSUS -Context $ctx
    Invoke-WUTDiagProxyAndNetwork -Context $ctx
    Invoke-WUTDiagEndpointAndTLS -Context $ctx
    Invoke-WUTDiagServicesAndBITS -Context $ctx
    Invoke-WUTDiagStorageAndServicing -Context $ctx
    Invoke-WUTDiagLogsAndHistory -Context $ctx
    Invoke-WUTCorrelator -Context $ctx
    $ctx._StartedTimer.Stop()
    $ctx.DurationSeconds = $ctx._StartedTimer.Elapsed.TotalSeconds
    $ctx.CompletedAtUtc = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    return $ctx
}

function Write-WUTAllReports {
    param([Parameter(Mandatory = $true)][object]$Context)
    if ($Context.Options.ConsoleOnly) { return @{} }
    $safeHost = (Invoke-WUTRedactText -Context $Context -Text $Context.Hostname) -replace '[^a-zA-Z0-9_\-]', '_'
    $reportDir = Join-Path $Context.Options.OutputPath ("${safeHost}_$($Context.RunId)")
    if (-not (Test-Path -LiteralPath $reportDir)) { $null = New-Item -ItemType Directory -Path $reportDir -Force }
    $Context.ReportDirectory = $reportDir
    $htmlPath = Join-Path $reportDir 'report.html'
    $jsonPath = Join-Path $reportDir 'report.json'
    $null = Write-WUTHtmlReport -Context $Context -FilePath $htmlPath
    $null = Write-WUTJsonReport -Context $Context -FilePath $jsonPath
    $Context.ReportFiles['HTML'] = $htmlPath
    $Context.ReportFiles['JSON'] = $jsonPath
    $escMd = New-WUTNetworkEscalationMarkdown -Context $Context
    if (-not [string]::IsNullOrEmpty($escMd)) {
        $escPath = Join-Path $reportDir 'Network-Escalation-Brief.md'
        Set-Content -LiteralPath $escPath -Value $escMd -Encoding UTF8
        $Context.ReportFiles['EscalationBrief'] = $escPath
    }
    if ($Context.Options.ExportBundle) {
        $zipPath = Export-WUTSupportBundle -Context $Context -ReportDir $reportDir
        $Context.ReportFiles['Bundle'] = $zipPath
    }
    return $Context.ReportFiles
}

. (Join-Path $PSScriptRoot 'Fixtures/MockProviders.ps1')

$testFiles = Get-ChildItem -LiteralPath (Join-Path $PSScriptRoot 'Unit') -Filter '*.Tests.ps1' | Sort-Object Name
foreach ($tf in $testFiles) {
    Write-Host "Running $($tf.Name)..." -ForegroundColor Cyan
    . $tf.FullName
}

Write-Host ''
Write-Host '================================================' -ForegroundColor White
Write-Host ("TOTAL PASSED: {0} | FAILED: {1}" -f $script:WUTTestStats.Passed, $script:WUTTestStats.Failed) -ForegroundColor $(if ($script:WUTTestStats.Failed -eq 0) { 'Green' } else { 'Red' })
Write-Host '================================================' -ForegroundColor White

if ($script:WUTTestStats.Failed -gt 0) {
    exit 1
}
exit 0
