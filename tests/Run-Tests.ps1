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
    'Core/Pipeline.ps1',
    'Diagnostics/01-SystemAndOS.ps1',
    'Diagnostics/02-PolicyAndWSUS.ps1',
    'Diagnostics/03-ProxyAndNetwork.ps1',
    'Diagnostics/04-EndpointAndTLS.ps1',
    'Diagnostics/05-ServicesAndBITS.ps1',
    'Diagnostics/06-StorageAndServicing.ps1',
    'Diagnostics/07-LogsAndHistory.ps1',
    'Analysis/Correlator.ps1',
    'Analysis/Comparator.ps1',
    'Remediation/Remediator.ps1',
    'Reporting/ConsoleReporter.ps1',
    'Reporting/JsonAndBundleReporter.ps1',
    'Reporting/HtmlReporter.ps1',
    'Reporting/InteractiveMenu.ps1'
)
foreach ($m in $modules) {
    . (Join-Path $srcDir $m)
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
