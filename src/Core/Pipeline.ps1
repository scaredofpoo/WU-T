# WU-T Shared Diagnostic Pipeline & Report Orchestration (single source of truth)

function Invoke-WUTDiagnosticPipeline {
    param(
        [hashtable]$Options = @{},
        [hashtable]$Providers = $null
    )

    $ctx = New-WUTContext -Options $Options -Providers $Providers

    $requested = @()
    if ($ctx.Options.Checks -and $ctx.Options.Checks.Count -gt 0) {
        foreach ($c in $ctx.Options.Checks) {
            if (-not [string]::IsNullOrWhiteSpace([string]$c)) {
                $requested += ([string]$c).Trim().ToLowerInvariant()
            }
        }
    }
    $runAll = ($requested.Count -eq 0 -or ($requested -contains 'all'))
    $wantSystem   = $runAll -or ($requested -contains 'system')
    $wantPolicy   = $runAll -or ($requested -contains 'policy') -or ($requested -contains 'wsus')
    $wantProxy    = $runAll -or ($requested -contains 'proxy')
    $wantNetwork  = $runAll -or ($requested -contains 'network') -or ($requested -contains 'endpoints') -or ($requested -contains 'tls')
    $wantServices = $runAll -or ($requested -contains 'services') -or ($requested -contains 'bits')
    $wantStorage  = $runAll -or ($requested -contains 'storage') -or ($requested -contains 'servicing')
    $wantLogs     = $runAll -or ($requested -contains 'logs') -or ($requested -contains 'history')

    # Network endpoint matrix depends on PolicyState (WSUS URL/mode) and ProxyState
    if ($wantNetwork) {
        $wantPolicy = $true
        $wantProxy = $true
    }

    if ($wantSystem)   { Invoke-WUTDiagSystemAndOS -Context $ctx }
    if ($wantPolicy)   { Invoke-WUTDiagPolicyAndWSUS -Context $ctx }
    if ($wantProxy)    { Invoke-WUTDiagProxyAndNetwork -Context $ctx }
    if ($wantNetwork)  { Invoke-WUTDiagEndpointAndTLS -Context $ctx }
    if ($wantServices) { Invoke-WUTDiagServicesAndBITS -Context $ctx }
    if ($wantStorage)  { Invoke-WUTDiagStorageAndServicing -Context $ctx }
    if ($wantLogs)     { Invoke-WUTDiagLogsAndHistory -Context $ctx }

    Invoke-WUTCorrelator -Context $ctx

    if (-not [string]::IsNullOrWhiteSpace($ctx.Options.CompareWith)) {
        Invoke-WUTServerComparison -Context $ctx
    }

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
