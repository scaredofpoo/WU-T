# WU-T Shared Diagnostic Pipeline & Report Orchestration (single source of truth)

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
