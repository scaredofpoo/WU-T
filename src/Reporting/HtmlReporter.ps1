# WU-T Self-Contained 100%-Offline HTML5 Report Generator (Zero external CDNs/fonts/links)

function ConvertTo-WUTHtmlEncoded {
    param([AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return '' }
    $s = $Text -replace '&', '&amp;'
    $s = $s -replace '<', '&lt;'
    $s = $s -replace '>', '&gt;'
    $s = $s -replace '"', '&quot;'
    $s = $s -replace "'", '&#39;'
    return $s
}

function Write-WUTHtmlReport {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [Parameter(Mandatory = $true)][string]$FilePath
    )

    $esc = {
        param($t)
        $clean = Invoke-WUTRedactText -Context $Context -Text ([string]$t)
        return (ConvertTo-WUTHtmlEncoded -Text $clean)
    }
    $escRaw = {
        param($t)
        return (ConvertTo-WUTHtmlEncoded -Text ([string]$t))
    }

    $totalChecks = $Context.Checks.Count
    $passCount = 0
    $warnCount = 0
    $failCount = 0
    $skipCount = 0
    foreach ($chk in $Context.Checks) {
        switch ($chk.Status) {
            'Pass'     { $passCount++ }
            'Warning'  { $warnCount++ }
            'Fail'     { $failCount++ }
            'Critical' { $failCount++ }
            'Skipped'  { $skipCount++ }
        }
    }

    $statusBadgeClass = switch ($Context.OverallStatus) {
        'Healthy'  { 'status-healthy' }
        'Degraded' { 'status-degraded' }
        default    { 'status-unhealthy' }
    }

    # Build Root Causes HTML
    $rcHtml = New-Object System.Text.StringBuilder
    if ($Context.RootCauses.Count -eq 0) {
        $null = $rcHtml.AppendLine('<div class="card empty-ok"><strong>All clear!</strong> No blocking root causes were detected on this server.</div>')
    } else {
        foreach ($rc in $Context.RootCauses) {
            $sevCls = "sev-$($rc.Severity.ToLowerInvariant())"
            $null = $rcHtml.AppendLine("<div class='card rc-card $sevCls'>")
            $null = $rcHtml.AppendLine("<div class='rc-head'><span class='badge $sevCls'>$(& $escRaw $rc.Severity)</span><h3>$(& $esc $rc.Title)</h3><span class='conf-pill'>$($rc.Confidence)% confidence</span></div>")
            $null = $rcHtml.AppendLine("<div class='conf-bar'><div class='conf-fill $sevCls' style='width:$($rc.Confidence)%'></div></div>")
            $null = $rcHtml.AppendLine("<p class='rc-expl'>$(& $esc $rc.Explanation)</p>")
            if ($rc.Evidence.Count -gt 0) {
                $null = $rcHtml.AppendLine('<ul class="ev-list">')
                foreach ($ev in $rc.Evidence) {
                    $null = $rcHtml.AppendLine("<li>$(& $esc $ev)</li>")
                }
                $null = $rcHtml.AppendLine('</ul>')
            }
            $null = $rcHtml.AppendLine('<div class="rc-meta">')
            $null = $rcHtml.AppendLine("<span class='meta-tag'>ID: $(& $escRaw $rc.Id)</span>")
            $null = $rcHtml.AppendLine("<span class='meta-tag'>Category: $(& $escRaw $rc.Category)</span>")
            if ($rc.RemediationIds.Count -gt 0) {
                $null = $rcHtml.AppendLine("<span class='meta-tag fix-tag'>Fix: $(& $escRaw ($rc.RemediationIds -join ', '))</span>")
            }
            $null = $rcHtml.AppendLine('</div>')
            if ($rc.RequiresExternalTeam) {
                $null = $rcHtml.AppendLine("<div class='esc-callout'><strong>Network / External Team Action:</strong> $(& $esc $rc.ExternalTeamAction)</div>")
            }
            $null = $rcHtml.AppendLine('</div>')
        }
    }

    # Build Proxy & Endpoint Matrix HTML
    $prxSummaryHtml = New-Object System.Text.StringBuilder
    if ($Context.ProxyState) {
        $ps = $Context.ProxyState
        $null = $prxSummaryHtml.AppendLine('<div class="kpi-grid proxy-grid">')
        $null = $prxSummaryHtml.AppendLine("<div class='mini-card'><div class='mini-label'>WinHTTP (SYSTEM)</div><div class='mini-val'>$(if ($ps.WinHttpProxy) { & $esc $ps.WinHttpProxy } else { 'DIRECT' })</div><div class='mini-sub'>Bypass: $(if ($ps.WinHttpBypass) { & $esc $ps.WinHttpBypass } else { '&lt;none&gt;' })</div></div>")
        $null = $prxSummaryHtml.AppendLine("<div class='mini-card'><div class='mini-label'>WinINET (Current User)</div><div class='mini-val'>$(if ($ps.CurrentUserEnabled -and $ps.CurrentUserProxy) { & $esc $ps.CurrentUserProxy } else { 'DIRECT' })</div><div class='mini-sub'>PAC: $(if ($ps.CurrentUserPac) { & $esc $ps.CurrentUserPac } else { '&lt;none&gt;' })</div></div>")
        $sysVal = if (-not $ps.SystemRegAvailable) { 'Skipped (non-elevated)' } elseif ($ps.SystemEnabled -and $ps.SystemProxy) { & $esc $ps.SystemProxy } else { 'DIRECT' }
        $null = $prxSummaryHtml.AppendLine("<div class='mini-card'><div class='mini-label'>WinINET (HKU\.DEFAULT)</div><div class='mini-val'>$sysVal</div><div class='mini-sub'>WPAD DNS: $(if ($null -eq $ps.WpadDnsOk) { 'N/A' } elseif ($ps.WpadDnsOk) { 'OK' } else { 'FAIL' })</div></div>")
        $null = $prxSummaryHtml.AppendLine('</div>')
    }

    $epTableHtml = New-Object System.Text.StringBuilder
    $curEps = New-Object System.Collections.Generic.List[object]
    $tpMap = @{}
    $tdMap = @{}
    $sysMap = @{}
    foreach ($er in $Context.EndpointResults) {
        switch ($er.Profile) {
            'Current'    { $curEps.Add($er) }
            'TestProxy'  { if (-not $tpMap.ContainsKey($er.Endpoint)) { $tpMap[$er.Endpoint] = $er } }
            'TestDirect' { if (-not $tdMap.ContainsKey($er.Endpoint)) { $tdMap[$er.Endpoint] = $er } }
            'System'     { if (-not $sysMap.ContainsKey($er.Endpoint)) { $sysMap[$er.Endpoint] = $er } }
        }
    }
    $hasTP = ($tpMap.Count -gt 0)
    $hasTD = ($tdMap.Count -gt 0)
    $hasSys = ($sysMap.Count -gt 0)

    $null = $epTableHtml.AppendLine('<div class="table-wrap"><table><thead><tr><th>Endpoint</th><th>Proxy Used</th><th>Current</th><th>HTTP</th><th>Range</th><th>TLS / Cert Issuer</th><th>Latency</th>')
    if ($hasTP) { $null = $epTableHtml.AppendLine('<th>TestProxy (A/B)</th>') }
    if ($hasTD) { $null = $epTableHtml.AppendLine('<th>TestDirect (A/B)</th>') }
    if ($hasSys) { $null = $epTableHtml.AppendLine('<th>SYSTEM Probe</th>') }
    $null = $epTableHtml.AppendLine('</tr></thead><tbody>')
    foreach ($ep in $curEps) {
        $stCls = "st-$($ep.Status.ToLowerInvariant())"
        $rng = if ($null -eq $ep.RangeSupported) { '-' } elseif ($ep.RangeSupported) { '<span class="st-pass">206 OK</span>' } else { '<span class="st-critical">NO 206</span>' }
        $tls = if ($ep.SslInspectionDetected) {
            "<span class='mitm-tag'>MITM: $(& $esc $ep.SslInspectionVendor)</span><br><small>$(& $esc $ep.CertIssuer)</small>"
        } elseif ($ep.TlsProtocol) {
            "$(& $escRaw $ep.TlsProtocol)<br><small>$(& $esc $ep.CertIssuer)</small>"
        } else { '-' }
        $null = $epTableHtml.AppendLine("<tr><td><strong>$(& $esc $ep.Endpoint)</strong><br><small>$(& $esc $ep.Url)</small></td><td>$(& $esc $ep.ProxyUsed)</td><td><span class='badge $stCls'>$(& $escRaw $ep.Status)</span></td><td>$($ep.HttpStatus)</td><td>$rng</td><td>$tls</td><td>$($ep.LatencyMs) ms</td>")
        if ($hasTP) {
            $alt = $tpMap[$ep.Endpoint]
            $null = $epTableHtml.AppendLine("<td>$(if ($alt) { "<span class='badge st-$($alt.Status.ToLowerInvariant())'>$($alt.Status) ($($alt.HttpStatus))</span>" } else { '-' })</td>")
        }
        if ($hasTD) {
            $alt = $tdMap[$ep.Endpoint]
            $null = $epTableHtml.AppendLine("<td>$(if ($alt) { "<span class='badge st-$($alt.Status.ToLowerInvariant())'>$($alt.Status) ($($alt.HttpStatus))</span>" } else { '-' })</td>")
        }
        if ($hasSys) {
            $alt = $sysMap[$ep.Endpoint]
            $null = $epTableHtml.AppendLine("<td>$(if ($alt) { "<span class='badge st-$($alt.Status.ToLowerInvariant())'>$($alt.Status) ($($alt.HttpStatus))</span>" } else { '-' })</td>")
        }
        $null = $epTableHtml.AppendLine('</tr>')
    }
    $null = $epTableHtml.AppendLine('</tbody></table></div>')

    # Build All Checks HTML
    $checksHtml = New-Object System.Text.StringBuilder
    foreach ($c in $Context.Checks) {
        $stCls = "st-$($c.Status.ToLowerInvariant())"
        $null = $checksHtml.AppendLine("<tr class='check-row' data-status='$(& $escRaw $c.Status)' data-cat='$(& $escRaw $c.Category)'><td><code>$(& $escRaw $c.CheckId)</code></td><td>$(& $escRaw $c.Category)</td><td><strong>$(& $esc $c.Name)</strong></td><td><span class='badge $stCls'>$(& $escRaw $c.Status)</span></td><td>$(& $esc $c.Summary)$(if ($c.Details) { "<br><small>$(& $esc $c.Details)</small>" })</td></tr>")
    }

    # Build Logs & Decoded Errors HTML
    $errHtml = New-Object System.Text.StringBuilder
    if ($Context.LogsState -and $Context.LogsState.DecodedErrors.Count -gt 0) {
        foreach ($d in $Context.LogsState.DecodedErrors) {
            $null = $errHtml.AppendLine("<tr><td><code>$(& $escRaw $d.Code)</code></td><td>$($d.Count)</td><td><strong>$(& $escRaw $d.Symbol)</strong></td><td>$(& $escRaw $d.Category)</td><td>$(& $esc $d.Description)</td></tr>")
        }
    } else {
        $null = $errHtml.AppendLine('<tr><td colspan="5">No Windows Update error codes found in scanned logs.</td></tr>')
    }

    $tlHtml = New-Object System.Text.StringBuilder
    if ($Context.LogsState -and $Context.LogsState.Timeline.Count -gt 0) {
        foreach ($ev in ($Context.LogsState.Timeline | Select-Object -First 30)) {
            $null = $tlHtml.AppendLine("<tr><td><small>$(& $escRaw $ev.Timestamp)</small></td><td>$(& $escRaw $ev.Source)</td><td>$(& $escRaw ($ev.ErrorCodes -join ', '))</td><td>$(& $esc $ev.Message)</td></tr>")
        }
    } else {
        $null = $tlHtml.AppendLine('<tr><td colspan="4">No failure timeline events recorded in the last 14 days.</td></tr>')
    }

    # Build Remediation Playbook HTML
    $catalog = Get-WUTRemediationCatalog -Context $Context
    $remHtml = New-Object System.Text.StringBuilder
    if ($Context.RemediationOutcomes.Count -gt 0) {
        $null = $remHtml.AppendLine('<h3>Remediation Execution Audit</h3><div class="table-wrap"><table><thead><tr><th>ID</th><th>Risk</th><th>Action</th><th>Verified</th><th>Details</th></tr></thead><tbody>')
        foreach ($ro in $Context.RemediationOutcomes) {
            $null = $remHtml.AppendLine("<tr><td><code>$(& $escRaw $ro.Id)</code></td><td>$(& $escRaw $ro.RiskTier)</td><td><strong>$(& $escRaw $ro.ActionTaken)</strong></td><td>$(if ($null -eq $ro.Verified) { '-' } elseif ($ro.Verified) { 'Yes' } else { 'No' })</td><td>$(& $esc $ro.Details) $(if ($ro.VerificationMessage) { "<br><small>$(& $esc $ro.VerificationMessage)</small>" })</td></tr>")
        }
        $null = $remHtml.AppendLine('</tbody></table></div>')
    }
    $null = $remHtml.AppendLine('<h3>Available Remediation Playbook</h3>')
    foreach ($a in $catalog) {
        $rCls = "risk-$($a.RiskTier.ToLowerInvariant())"
        $cmdEsc = & $esc $a.ManualCommand
        $null = $remHtml.AppendLine("<div class='card rem-card'><div class='rc-head'><span class='badge $rCls'>$(& $escRaw $a.RiskTier) Risk</span><h3>$(& $escRaw $a.Id): $(& $esc $a.Title)</h3>$(if ($a.RequiresReboot) { "<span class='meta-tag'>Reboot Recommended</span>" })</div><p>$(& $esc $a.Description)</p><div class='cmd-box'><code>$cmdEsc</code><button class='copy-btn copy-prev'>Copy</button></div></div>")
    }

    # Build Network Team Escalation Brief HTML
    $escMd = New-WUTNetworkEscalationMarkdown -Context $Context
    $escHtmlBlock = if (-not [string]::IsNullOrEmpty($escMd)) {
        $escMdSafe = ConvertTo-WUTHtmlEncoded -Text $escMd
        "<div class='card'><div class='rc-head'><h3>Ready-to-Send Network Team Escalation Brief</h3><button class='copy-btn' id='copyEscBtn'>Copy Markdown</button></div><pre id='escMdContent' class='md-pre'>$escMdSafe</pre></div>"
    } else {
        '<div class="card empty-ok">No external proxy, firewall, TLS/MITM, or WSUS server escalation is currently required.</div>'
    }

    # Build Server Comparison HTML (Working vs Current)
    $cmpHtml = New-Object System.Text.StringBuilder
    if ($null -ne $Context.ComparisonReport) {
        $cr = $Context.ComparisonReport
        $null = $cmpHtml.AppendLine("<div class='card'><div class='rc-head'><h3>Working Server Baseline: $(& $esc $cr.WorkingHostname)</h3><span class='meta-tag'>Mode: $(& $escRaw $cr.WorkingMode)</span><span class='meta-tag'>Status: $(& $escRaw $cr.WorkingOverallStatus)</span><span class='meta-tag'>Diffs: $($cr.TotalDifferences) ($($cr.CriticalDifferences) Critical/High)</span></div><p>$(& $esc $cr.Summary)</p></div>")
        if ($cr.Differences.Count -gt 0) {
            $null = $cmpHtml.AppendLine('<h3>Configuration &amp; Connectivity Differences</h3><div class="table-wrap" style="margin-bottom:16px"><table><thead><tr><th>Impact</th><th>Category</th><th>Setting / Item</th><th>Working Server</th><th>Current Server</th></tr></thead><tbody>')
            foreach ($df in $cr.Differences) {
                $impCls = switch ($df.Impact) { 'Critical' { 'st-critical' } 'High' { 'st-fail' } 'Medium' { 'st-warning' } default { 'st-info' } }
                $null = $cmpHtml.AppendLine("<tr><td><span class='badge $impCls'>$(& $escRaw $df.Impact)</span></td><td>$(& $escRaw $df.Category)</td><td><strong>$(& $esc $df.Item)</strong>$(if ($df.Note) { "<br><small>$(& $esc $df.Note)</small>" })</td><td>$(& $esc $df.WorkingServer)</td><td>$(& $esc $df.CurrentServer)</td></tr>")
            }
            $null = $cmpHtml.AppendLine('</tbody></table></div>')
        } else {
            $null = $cmpHtml.AppendLine('<div class="card empty-ok">No configuration or endpoint differences found against the working server.</div>')
        }
        if ($cr.CheckDeltas.Count -gt 0) {
            $null = $cmpHtml.AppendLine('<h3>Check Regressions (Healthy on Working Server, Failing/Warning Here)</h3><div class="table-wrap"><table><thead><tr><th>Check ID</th><th>Category</th><th>Check</th><th>Working</th><th>Current</th><th>Summary</th></tr></thead><tbody>')
            foreach ($cd in $cr.CheckDeltas) {
                $wCls = "st-$($cd.WorkingStatus.ToLowerInvariant())"
                $cCls = "st-$($cd.CurrentStatus.ToLowerInvariant())"
                $null = $cmpHtml.AppendLine("<tr><td><code>$(& $escRaw $cd.CheckId)</code></td><td>$(& $escRaw $cd.Category)</td><td><strong>$(& $esc $cd.Name)</strong></td><td><span class='badge $wCls'>$(& $escRaw $cd.WorkingStatus)</span></td><td><span class='badge $cCls'>$(& $escRaw $cd.CurrentStatus)</span></td><td>$(& $esc $cd.CurrentSummary)</td></tr>")
            }
            $null = $cmpHtml.AppendLine('</tbody></table></div>')
        }
    } else {
        $null = $cmpHtml.AppendLine('<div class="card">No server comparison was performed for this run. To compare this server against a known-good server, run WU-T on the working server first and pass its <code>report.json</code> via <code>-CompareWith .\working-report.json</code>.</div>')
    }
    $cmpTabLabel = if ($null -ne $Context.ComparisonReport) { "Server Comparison ($($Context.ComparisonReport.TotalDifferences))" } else { 'Server Comparison' }

    $html = @"
<!DOCTYPE html>
<html lang="en" data-theme="dark">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>WU-T Report - $(& $esc $Context.Hostname)</title>
<style>
:root{--bg:#0f172a;--surface:#1e293b;--surface2:#263348;--text:#e2e8f0;--muted:#94a3b8;--border:#334155;--accent:#38bdf8;--ok:#22c55e;--warn:#f59e0b;--bad:#ef4444;--info:#60a5fa}
[data-theme="light"]{--bg:#f8fafc;--surface:#ffffff;--surface2:#f1f5f9;--text:#0f172a;--muted:#475569;--border:#cbd5e1;--accent:#0284c7;--ok:#15803d;--warn:#b45309;--bad:#b91c1c;--info:#1d4ed8}
*{box-sizing:border-box}body{margin:0;font-family:-apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;background:var(--bg);color:var(--text);line-height:1.45}
.header{background:var(--surface);border-bottom:1px solid var(--border);padding:16px 24px;display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px}
.title h1{margin:0;font-size:20px}.title small{color:var(--muted)}
.header-right{display:flex;gap:10px;align-items:center}
.theme-btn,.copy-btn,.filter-btn{background:var(--surface2);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:6px 12px;cursor:pointer;font-size:12px}
.theme-btn:hover,.copy-btn:hover,.filter-btn:hover{border-color:var(--accent)}
.filter-btn.active{background:var(--accent);color:#0f172a;border-color:var(--accent);font-weight:600}
.status-banner{padding:8px 14px;border-radius:999px;font-weight:700;font-size:12px;letter-spacing:.05em;text-transform:uppercase}
.status-healthy{background:rgba(34,197,94,.2);color:var(--ok);border:1px solid var(--ok)}
.status-degraded{background:rgba(245,158,11,.2);color:var(--warn);border:1px solid var(--warn)}
.status-unhealthy{background:rgba(239,68,68,.2);color:var(--bad);border:1px solid var(--bad)}
.container{max-width:1280px;margin:0 auto;padding:20px 24px}
.kpi-grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:12px;margin-bottom:18px}
.proxy-grid{grid-template-columns:repeat(auto-fit,minmax(260px,1fr))}
.kpi,.mini-card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:14px}
.kpi .val{font-size:26px;font-weight:700}.kpi .lbl,.mini-label{font-size:12px;color:var(--muted);text-transform:uppercase;letter-spacing:.04em}
.mini-val{font-size:14px;font-weight:600;margin-top:4px;word-break:break-all}.mini-sub{font-size:12px;color:var(--muted);margin-top:4px;word-break:break-all}
.tabs{display:flex;gap:6px;flex-wrap:wrap;border-bottom:1px solid var(--border);margin-bottom:18px}
.tab-btn{background:transparent;color:var(--muted);border:none;border-bottom:2px solid transparent;padding:10px 14px;cursor:pointer;font-size:14px;font-weight:600}
.tab-btn.active{color:var(--accent);border-bottom-color:var(--accent)}
.tab-pane{display:none}.tab-pane.active{display:block}
.card{background:var(--surface);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:14px}
.rc-card{border-left:4px solid var(--info)}.rc-card.sev-critical,.rc-card.sev-high{border-left-color:var(--bad)}.rc-card.sev-medium{border-left-color:var(--warn)}
.rc-head{display:flex;align-items:center;gap:10px;flex-wrap:wrap}.rc-head h3{margin:0;font-size:16px;flex:1}
.badge{display:inline-block;padding:2px 8px;border-radius:999px;font-size:11px;font-weight:700;text-transform:uppercase}
.sev-critical,.sev-high,.st-critical,.st-fail,.risk-high{background:rgba(239,68,68,.2);color:var(--bad)}
.sev-medium,.st-warning,.risk-medium{background:rgba(245,158,11,.2);color:var(--warn)}
.sev-low,.st-info,.st-skipped{background:rgba(96,165,250,.2);color:var(--info)}
.st-pass,.risk-low{background:rgba(34,197,94,.2);color:var(--ok)}
.conf-pill{font-size:12px;color:var(--muted)}
.conf-bar{height:4px;background:var(--surface2);border-radius:4px;margin:8px 0 10px;overflow:hidden}
.conf-fill{height:100%;background:var(--accent)}.conf-fill.sev-critical,.conf-fill.sev-high{background:var(--bad)}.conf-fill.sev-medium{background:var(--warn)}
.ev-list{margin:8px 0;padding-left:20px;font-size:13px;color:var(--muted)}
.rc-meta{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}.meta-tag{font-size:11px;padding:2px 8px;border-radius:4px;background:var(--surface2);color:var(--muted)}.fix-tag{color:var(--accent)}
.esc-callout{margin-top:10px;padding:10px 12px;border-radius:6px;background:rgba(239,68,68,.1);border:1px solid rgba(239,68,68,.35);font-size:13px}
.mitm-tag{color:var(--bad);font-weight:700;font-size:12px}
.table-wrap{overflow-x:auto;background:var(--surface);border:1px solid var(--border);border-radius:10px}
table{width:100%;border-collapse:collapse;font-size:13px}th,td{padding:10px 12px;text-align:left;border-bottom:1px solid var(--border);vertical-align:top}
th{background:var(--surface2);font-size:12px;text-transform:uppercase;letter-spacing:.03em;color:var(--muted)}
.toolbar{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:12px;align-items:center}
.search-input{background:var(--surface);color:var(--text);border:1px solid var(--border);border-radius:6px;padding:7px 10px;min-width:240px}
.cmd-box{display:flex;gap:8px;align-items:center;background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:8px 10px;margin-top:8px}
.cmd-box code{flex:1;overflow-x:auto;white-space:nowrap;font-family:ui-monospace,Consolas,monospace;font-size:12px}
.md-pre{background:var(--bg);border:1px solid var(--border);border-radius:6px;padding:14px;overflow-x:auto;white-space:pre-wrap;font-family:ui-monospace,Consolas,monospace;font-size:12px}
.empty-ok{border-left:4px solid var(--ok)}
</style>
</head>
<body>
<div class="header">
  <div class="title">
    <h1>WU-T Diagnostic Report &mdash; $(& $esc $Context.Hostname)</h1>
    <small>$(& $esc $Context.OSInfo.Caption) (Build $(& $escRaw $Context.OSInfo.BuildNumber)) &bull; Mode: $(& $escRaw $Context.DetectedMode) &bull; Run: $(& $escRaw $Context.RunId) &bull; $(& $escRaw $Context.StartedAtUtc) &bull; Redacted: $($Context.Options.Redact)</small>
  </div>
  <div class="header-right">
    <span class="status-banner $statusBadgeClass">$(& $escRaw $Context.OverallStatus)</span>
    <button class="theme-btn" id="themeBtn">Toggle Light/Dark</button>
  </div>
</div>
<div class="container">
  <div class="kpi-grid">
    <div class="kpi"><div class="lbl">Root Causes</div><div class="val">$($Context.RootCauses.Count)</div></div>
    <div class="kpi"><div class="lbl">Checks Passed</div><div class="val" style="color:var(--ok)">$passCount / $totalChecks</div></div>
    <div class="kpi"><div class="lbl">Warnings</div><div class="val" style="color:var(--warn)">$warnCount</div></div>
    <div class="kpi"><div class="lbl">Fail / Critical</div><div class="val" style="color:var(--bad)">$failCount</div></div>
    <div class="kpi"><div class="lbl">Skipped</div><div class="val" style="color:var(--info)">$skipCount</div></div>
    <div class="kpi"><div class="lbl">Scan Duration</div><div class="val">$([math]::Round($Context.DurationSeconds, 1))s</div></div>
  </div>
  <div class="tabs">
    <button class="tab-btn active" data-tab="overview">Overview &amp; Root Causes</button>
    <button class="tab-btn" data-tab="proxy">Proxy &amp; Endpoint Matrix</button>
    <button class="tab-btn" data-tab="checks">All Checks ($totalChecks)</button>
    <button class="tab-btn" data-tab="logs">Logs &amp; Error Decoder</button>
    <button class="tab-btn" data-tab="remediation">Remediation Playbook</button>
    <button class="tab-btn" data-tab="escalation">Network Escalation Brief</button>
    <button class="tab-btn" data-tab="comparison">$cmpTabLabel</button>
  </div>
  <div id="tab-overview" class="tab-pane active">$($rcHtml.ToString())</div>
  <div id="tab-proxy" class="tab-pane">$($prxSummaryHtml.ToString())$($epTableHtml.ToString())</div>
  <div id="tab-checks" class="tab-pane">
    <div class="toolbar">
      <input id="checkSearch" class="search-input" type="text" placeholder="Search checks, error codes, or details...">
      <button class="filter-btn active" data-filter="ALL">All</button>
      <button class="filter-btn" data-filter="Critical">Critical</button>
      <button class="filter-btn" data-filter="Fail">Fail</button>
      <button class="filter-btn" data-filter="Warning">Warning</button>
      <button class="filter-btn" data-filter="Pass">Pass</button>
      <button class="filter-btn" data-filter="Skipped">Skipped</button>
    </div>
    <div class="table-wrap"><table><thead><tr><th>ID</th><th>Category</th><th>Check</th><th>Status</th><th>Summary &amp; Details</th></tr></thead><tbody id="checksBody">$($checksHtml.ToString())</tbody></table></div>
  </div>
  <div id="tab-logs" class="tab-pane">
    <h3>Decoded Windows Update Error Codes</h3>
    <div class="table-wrap" style="margin-bottom:16px"><table><thead><tr><th>HRESULT</th><th>Count</th><th>Symbol</th><th>Category</th><th>Description</th></tr></thead><tbody>$($errHtml.ToString())</tbody></table></div>
    <h3>Recent Failure Timeline (14 Days)</h3>
    <div class="table-wrap"><table><thead><tr><th>Timestamp</th><th>Source</th><th>Codes</th><th>Message</th></tr></thead><tbody>$($tlHtml.ToString())</tbody></table></div>
  </div>
  <div id="tab-remediation" class="tab-pane">$($remHtml.ToString())</div>
  <div id="tab-escalation" class="tab-pane">$escHtmlBlock</div>
  <div id="tab-comparison" class="tab-pane">$($cmpHtml.ToString())</div>
</div>
<script>
(function(){
  var tabs=document.querySelectorAll('.tab-btn');
  for(var i=0;i<tabs.length;i++){
    tabs[i].addEventListener('click',function(){
      for(var j=0;j<tabs.length;j++){tabs[j].classList.remove('active');}
      var panes=document.querySelectorAll('.tab-pane');
      for(var k=0;k<panes.length;k++){panes[k].classList.remove('active');}
      this.classList.add('active');
      var target=document.getElementById('tab-'+this.getAttribute('data-tab'));
      if(target){target.classList.add('active');}
    });
  }
  document.getElementById('themeBtn').addEventListener('click',function(){
    var root=document.documentElement;
    root.setAttribute('data-theme',root.getAttribute('data-theme')==='dark'?'light':'dark');
  });
  var activeFilter='ALL';
  function filterChecks(){
    var q=(document.getElementById('checkSearch').value||'').toLowerCase();
    var rows=document.querySelectorAll('.check-row');
    for(var i=0;i<rows.length;i++){
      var st=rows[i].getAttribute('data-status');
      var txt=rows[i].textContent.toLowerCase();
      var okStatus=(activeFilter==='ALL'||st===activeFilter);
      var okText=(!q||txt.indexOf(q)>=0);
      rows[i].style.display=(okStatus&&okText)?'':'none';
    }
  }
  var fbtns=document.querySelectorAll('.filter-btn');
  for(var f=0;f<fbtns.length;f++){
    fbtns[f].addEventListener('click',function(){
      for(var x=0;x<fbtns.length;x++){fbtns[x].classList.remove('active');}
      this.classList.add('active');
      activeFilter=this.getAttribute('data-filter');
      filterChecks();
    });
  }
  var sInput=document.getElementById('checkSearch');
  if(sInput){sInput.addEventListener('input',filterChecks);}
  function copyText(txt,btn){
    function markCopied(){btn.textContent='Copied!';setTimeout(function(){btn.textContent=btn.getAttribute('data-orig')||'Copy';},1200);}
    function fallbackCopy(){
      var ta=document.createElement('textarea');
      ta.value=txt;ta.style.position='fixed';ta.style.left='-9999px';
      document.body.appendChild(ta);ta.focus();ta.select();
      try{if(document.execCommand('copy')){markCopied();}}catch(e){}
      document.body.removeChild(ta);
    }
    if(navigator.clipboard&&navigator.clipboard.writeText){
      navigator.clipboard.writeText(txt).then(markCopied,fallbackCopy);
    }else{
      fallbackCopy();
    }
  }
  var cbtns=document.querySelectorAll('.copy-btn.copy-prev');
  for(var c=0;c<cbtns.length;c++){
    cbtns[c].setAttribute('data-orig',cbtns[c].textContent);
    cbtns[c].addEventListener('click',function(){var el=this.previousElementSibling;if(el){copyText(el.textContent,this);}});
  }
  var eBtn=document.getElementById('copyEscBtn');
  if(eBtn){
    eBtn.setAttribute('data-orig','Copy Markdown');
    eBtn.addEventListener('click',function(){var el=document.getElementById('escMdContent');if(el){copyText(el.textContent,eBtn);}});
  }
})();
</script>
</body>
</html>
"@

    Set-Content -LiteralPath $FilePath -Value $html -Encoding UTF8
    return $FilePath
}
