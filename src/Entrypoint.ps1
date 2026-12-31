# WU-T Entrypoint (also serves as the template top-level param block for dist/Invoke-WUTroubleshooter.ps1)
<#
.SYNOPSIS
    WU-T: Ultimate Windows Server Windows Update Diagnostics & Remediation Tool.
.DESCRIPTION
    Diagnoses Direct-to-Microsoft (proxy/firewall) and WSUS update issues across Windows Server 2012 R2 through 2025.
    Read-only by default. Produces console triage summary, self-contained offline HTML report, structured JSON,
    and an optional Network Team Escalation Brief.
.PARAMETER Deep
    Runs deeper diagnostics: live WUA search probe, offline cached metadata search, DISM /ScanHealth, and Get-WindowsUpdateLog ETL merge (2016+).
.PARAMETER OfflineSearch
    Runs a fast offline WUA metadata search against the local DataStore.edb cache ($searcher.Online = $false) in an isolated worker process.
.PARAMETER Checks
    Optional list of diagnostic categories to run (default: All). Supported values: All, System, Policy, Proxy, Network, Services, Storage, Logs.
.PARAMETER CompareWith
    Path to a working server's WU-T report.json file to generate a side-by-side differential comparison (Console, HTML Server Comparison tab, JSON).
.PARAMETER WuaTimeoutSeconds
    Hard timeout in seconds for the out-of-process WUA COM worker (default: 90). Prevents wedged WUA COM calls from hanging the script.
.PARAMETER TestProxy
    Runs a side-by-side A/B endpoint matrix comparison through the specified alternate proxy URL.
.PARAMETER TestDirect
    Runs a side-by-side A/B endpoint matrix comparison bypassing any configured proxy (direct egress).
.PARAMETER TestAsSystem
    Opt-in live probe running under NT AUTHORITY\SYSTEM via a self-deleting one-shot scheduled task (Admin only).
.PARAMETER Remediate
    Invokes the tiered Remediation Engine (Low/Medium/High risk) with backups, audit log, and post-fix verification.
    Never automatically reboots the server.
.PARAMETER RemediationIds
    Specific remediation action IDs to apply when using -Remediate.
.PARAMETER AutoApproveLowRisk
    Automatically applies Low-risk remediation actions during non-interactive -Remediate runs.
.PARAMETER Force
    Confirms explicitly named -RemediationIds actions during non-interactive -Remediate runs.
.PARAMETER Interactive
    Forces the Windows Server Core compatible guided interactive console menu (default when run with no arguments).
.PARAMETER NoMenu
    Disables the default interactive console menu and runs a single non-interactive diagnostic pass (alias: -NonInteractive).
.PARAMETER ConfigPath
    Path to an optional company baseline JSON file to detect proxy/WSUS/policy drift.
.PARAMETER OutputPath
    Root directory for timestamped report output (default: .\WU-T_Reports).
.PARAMETER ConsoleOnly
    Prints the console summary without writing report files to disk.
.PARAMETER Quiet
    Suppresses the console report output (ideal for RMM/automation consuming JSON reports and exit codes).
.PARAMETER NoParallel
    Disables RunspacePool parallel endpoint probing and forces sequential probes.
.PARAMETER ExportBundle
    Creates a compressed .zip support bundle containing reports and sanitized raw diagnostic artifacts.
.PARAMETER Redact
    Anonymizes internal hostnames, domains, private IPs, and DOMAIN\user references in generated reports.
.PARAMETER TimeoutSeconds
    Per-endpoint network probe timeout in seconds (default: 15).
.PARAMETER SkipExit
    When dot-sourced or invoked in-process (e.g. automated tests), skips calling `exit` and returns the context object.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [switch]$Deep,
    [switch]$OfflineSearch,
    [string[]]$Checks = @('All'),
    [string]$CompareWith = '',
    [int]$WuaTimeoutSeconds = 90,
    [string]$TestProxy = '',
    [switch]$TestDirect,
    [switch]$TestAsSystem,
    [switch]$Remediate,
    [string[]]$RemediationIds = @(),
    [switch]$AutoApproveLowRisk,
    [switch]$Force,
    [switch]$Interactive,
    [Alias('NonInteractive')][switch]$NoMenu,
    [string]$ConfigPath = '',
    [string]$OutputPath = '',
    [switch]$ConsoleOnly,
    [switch]$Quiet,
    [switch]$NoParallel,
    [switch]$ExportBundle,
    [switch]$Redact,
    [int]$TimeoutSeconds = 15,
    [switch]$SkipExit
)

# __WUT_MODULE_LOADER_START__
$script:WUTRootDir = $PSScriptRoot
if ([string]::IsNullOrEmpty($script:WUTRootDir)) {
    $script:WUTRootDir = Split-Path -Parent $MyInvocation.MyCommand.Path
}
$wutModules = @(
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
foreach ($rel in $wutModules) {
    $full = Join-Path $script:WUTRootDir $rel
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Required WU-T module file missing: $full"
    }
    . $full
}
# __WUT_MODULE_LOADER_END__

# Main Execution Guard
try {
    # Open interactive menu by default unless suppressed or invoked as a one-shot CLI/automation command
    $inputRedirected = $false
    try { $inputRedirected = [Console]::IsInputRedirected } catch { $inputRedirected = $false }
    $hasOneShotFlag = ($Deep -or $OfflineSearch -or -not [string]::IsNullOrEmpty($CompareWith) -or
        -not [string]::IsNullOrEmpty($TestProxy) -or $TestDirect -or $TestAsSystem -or
        $Remediate -or $ExportBundle -or $ConsoleOnly -or
        ($Checks.Count -gt 0 -and -not ($Checks.Count -eq 1 -and ([string]$Checks[0]).ToLowerInvariant() -eq 'all')))
    $launchMenu = [bool]$Interactive
    if (-not $launchMenu -and -not $NoMenu -and -not $Quiet -and -not $SkipExit -and -not $hasOneShotFlag -and -not $inputRedirected) {
        $launchMenu = $true
    }

    $wutOpts = @{
        Deep               = [bool]$Deep
        OfflineSearch      = [bool]$OfflineSearch
        Checks             = $Checks
        CompareWith        = $CompareWith
        WuaTimeoutSeconds  = $WuaTimeoutSeconds
        TestProxy          = $TestProxy
        TestDirect         = [bool]$TestDirect
        TestAsSystem       = [bool]$TestAsSystem
        Remediate          = [bool]$Remediate
        WhatIfMode         = [bool]$WhatIfPreference
        AutoApproveLowRisk = [bool]$AutoApproveLowRisk
        Force              = [bool]$Force
        RemediationIds     = $RemediationIds
        Interactive        = $launchMenu
        ConsoleOnly        = [bool]$ConsoleOnly
        Quiet              = [bool]$Quiet
        NoParallel         = [bool]$NoParallel
        ExportBundle       = [bool]$ExportBundle
        Redact             = [bool]$Redact
        ConfigPath         = $ConfigPath
        OutputPath         = $OutputPath
        TimeoutSeconds     = $TimeoutSeconds
    }

    if ($launchMenu -and -not $Quiet) {
        Write-Host 'WU-T: Running initial fast read-only diagnosis before opening interactive menu...' -ForegroundColor Cyan
    }

    $wutContext = Invoke-WUTDiagnosticPipeline -Options $wutOpts

    if ($launchMenu) {
        $null = Write-WUTAllReports -Context $wutContext
        $wutContext = Start-WUTInteractiveMenu -Context $wutContext
    } else {
        if ($Remediate) {
            Invoke-WUTRemediation -Context $wutContext -RemediationIds $RemediationIds `
                -WhatIfMode:$WhatIfPreference -AutoApproveLowRisk:$AutoApproveLowRisk -Force:$Force
        }
        $null = Write-WUTAllReports -Context $wutContext
        if (-not $Quiet) {
            Write-WUTConsoleReport -Context $wutContext
        }
    }

    if ($SkipExit) {
        return $wutContext
    }
    exit ([int]$wutContext.ExitCode)
} catch {
    Write-Host "[CRIT] WU-T fatal error: $($_.Exception.Message)" -ForegroundColor Red
    if ($SkipExit) { throw }
    exit 4
}
