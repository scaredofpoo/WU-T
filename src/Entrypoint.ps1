# WU-T Entrypoint (also serves as the template top-level param block for dist/Invoke-WUTroubleshooter.ps1)
<#
.SYNOPSIS
    WU-T: Ultimate Windows Server Windows Update Diagnostics & Remediation Tool.
.DESCRIPTION
    Diagnoses Direct-to-Microsoft (proxy/firewall) and WSUS update issues across Windows Server 2012 R2 through 2025.
    Read-only by default. Produces console triage summary, self-contained offline HTML report, structured JSON,
    and an optional Network Team Escalation Brief.
.PARAMETER Deep
    Runs deeper diagnostics: live WUA search probe, DISM /ScanHealth, and Get-WindowsUpdateLog ETL merge (2016+).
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
    Launches the Windows Server Core compatible guided interactive console menu.
.PARAMETER ConfigPath
    Path to an optional company baseline JSON file to detect proxy/WSUS/policy drift.
.PARAMETER OutputPath
    Root directory for timestamped report output (default: .\WU-T_Reports).
.PARAMETER ConsoleOnly
    Prints the console summary without writing report files to disk.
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
    [string]$TestProxy = '',
    [switch]$TestDirect,
    [switch]$TestAsSystem,
    [switch]$Remediate,
    [string[]]$RemediationIds = @(),
    [switch]$AutoApproveLowRisk,
    [switch]$Force,
    [switch]$Interactive,
    [string]$ConfigPath = '',
    [string]$OutputPath = '',
    [switch]$ConsoleOnly,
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
foreach ($rel in $wutModules) {
    $full = Join-Path $script:WUTRootDir $rel
    if (-not (Test-Path -LiteralPath $full -PathType Leaf)) {
        throw "Required WU-T module file missing: $full"
    }
    . $full
}
# __WUT_MODULE_LOADER_END__

function Invoke-WUTDiagnosticPipeline {
    param(
        [hashtable]$Options = @{},
        [hashtable]$Providers = $null
    )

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
    if (-not (Test-Path -LiteralPath $reportDir)) {
        $null = New-Item -ItemType Directory -Path $reportDir -Force
    }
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

# Main Execution Guard
try {
    $wutOpts = @{
        Deep               = [bool]$Deep
        TestProxy          = $TestProxy
        TestDirect         = [bool]$TestDirect
        TestAsSystem       = [bool]$TestAsSystem
        Remediate          = [bool]$Remediate
        WhatIfMode         = [bool]$WhatIfPreference
        AutoApproveLowRisk = [bool]$AutoApproveLowRisk
        Force              = [bool]$Force
        RemediationIds     = $RemediationIds
        Interactive        = [bool]$Interactive
        ConsoleOnly        = [bool]$ConsoleOnly
        ExportBundle       = [bool]$ExportBundle
        Redact             = [bool]$Redact
        ConfigPath         = $ConfigPath
        OutputPath         = $OutputPath
        TimeoutSeconds     = $TimeoutSeconds
    }

    $wutContext = Invoke-WUTDiagnosticPipeline -Options $wutOpts

    if ($Interactive) {
        $wutContext = Start-WUTInteractiveMenu -Context $wutContext
    } else {
        if ($Remediate) {
            Invoke-WUTRemediation -Context $wutContext -RemediationIds $RemediationIds `
                -WhatIfMode:$WhatIfPreference -AutoApproveLowRisk:$AutoApproveLowRisk -Force:$Force
        }
        $null = Write-WUTAllReports -Context $wutContext
        Write-WUTConsoleReport -Context $wutContext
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
