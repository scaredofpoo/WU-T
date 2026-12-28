# WU-T Tiered Remediation Engine (Low/Medium/High risk, WhatIf, Backups, Audit Log, Never Auto-Reboots)

function Save-WUTWinHttpDumpBackup {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [Parameter(Mandatory = $true)][string]$BackupDir
    )
    $p = $Context.Providers
    $dumpPath = Join-Path $BackupDir 'winhttp-before.netsh'
    $txtPath = Join-Path $BackupDir 'winhttp-backup.txt'

    $wh = & $p.GetWinHttpProxy
    if ($wh -and -not [string]::IsNullOrEmpty($wh.NetshOutput)) {
        $wh.NetshOutput | Set-Content -LiteralPath $txtPath -Encoding UTF8
    }

    $dumpOk = $false
    try {
        $dumpRes = & $p.InvokeProcess -FilePath 'netsh.exe' -Arguments 'winhttp dump' -TimeoutSeconds 15
        if ($dumpRes -and $dumpRes.ExitCode -eq 0 -and -not [string]::IsNullOrWhiteSpace($dumpRes.StdOut) -and ($dumpRes.StdOut -match '(?i)winhttp')) {
            $dumpRes.StdOut | Set-Content -LiteralPath $dumpPath -Encoding UTF8
            $dumpOk = $true
        }
    } catch { $dumpOk = $false }

    return [PSCustomObject]@{
        WinHttp      = $wh
        DumpCreated  = $dumpOk
        DumpPath     = if ($dumpOk) { $dumpPath } else { $txtPath }
        RollbackHint = if ($dumpOk) { "Rollback: netsh -f `"$dumpPath`"" } else { "Backup saved to `"$txtPath`"" }
    }
}

function Assert-WUTNetshSafeValue {
    param(
        [Parameter(Mandatory = $true)][string]$Label,
        [Parameter(Mandatory = $true)][string]$Value,
        [switch]$HostnameOnly
    )
    if ($Value -match '["\r\n]') {
        throw "Unsafe characters (quotes or newlines) detected in $Label; refusing to invoke netsh."
    }
    if ($HostnameOnly -and ($Value -notmatch '^[a-zA-Z0-9.-]+$')) {
        throw "Invalid hostname '$Value' in $Label; refusing to invoke netsh."
    }
}

function Get-WUTRemediationCatalog {
    param([object]$Context = $null)

    $wsusHost = if ($Context -and $Context.PolicyState -and $Context.PolicyState.WsusHost) { $Context.PolicyState.WsusHost } else { '<wsus-host>' }
    $curBypass = if ($Context -and $Context.ProxyState -and $Context.ProxyState.WinHttpBypass) { $Context.ProxyState.WinHttpBypass } else { '<local>' }
    $targetProxy = if ($Context -and $Context.Options.TestProxyRaw) { $Context.Options.TestProxyRaw }
        elseif ($Context -and $Context.Baseline -and $Context.Baseline.ExpectedWinHttpProxy) { $Context.Baseline.ExpectedWinHttpProxy }
        elseif ($Context -and $Context.ProxyState -and $Context.ProxyState.CurrentUserProxy) { $Context.ProxyState.CurrentUserProxy }
        else { 'proxy.company.internal:8080' }
    $targetProxyDisplay = Invoke-WUTSanitizeProxyUrl -Value $targetProxy

    return @(
        (New-WUTRemediationAction -Id 'REM-SVC-REPAIR' -Title 'Repair & Start Core Windows Update Services' -RiskTier 'Low' -Category 'Services' `
            -Description 'Sets Disabled/incorrect startup modes back to Automatic/Manual and starts wuauserv, bits, cryptsvc, and trustedinstaller.' `
            -ManualCommand 'Set-Service wuauserv,bits,cryptsvc,trustedinstaller -StartupType Manual; Start-Service cryptsvc,bits,wuauserv' `
            -BackupDescription 'Saves current service status & startup modes to services-backup.json.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $svcs = @('cryptsvc', 'bits', 'wuauserv', 'trustedinstaller', 'msiserver')
                $snap = @()
                foreach ($s in $svcs) {
                    $info = & $p.GetServiceInfo $s
                    if ($info) { $snap += $info }
                }
                ($snap | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $backupDir 'services-backup.json') -Encoding UTF8
                foreach ($s in $svcs) {
                    $st = if ($s -eq 'cryptsvc') { 'Automatic' } else { 'Manual' }
                    & $p.RestartOrStartService -Name $s -StartupType $st
                }
                return 'Repaired startup types and started core Windows Update services.'
            } `
            -Verify {
                param($ctx)
                $p = $ctx.Providers
                $bad = @()
                foreach ($s in @('cryptsvc', 'bits', 'wuauserv', 'trustedinstaller')) {
                    $i = & $p.GetServiceInfo $s
                    if ($i -and ([string]$i.StartType).ToLowerInvariant() -eq 'disabled') { $bad += $s }
                }
                if ($bad.Count -eq 0) {
                    return [PSCustomObject]@{ Ok = $true; Message = 'All core services are enabled and accessible.' }
                }
                return [PSCustomObject]@{ Ok = $false; Message = "Service(s) still disabled: $($bad -join ', ')." }
            }),

        (New-WUTRemediationAction -Id 'REM-BITS-CLEAR' -Title 'Clear Stuck / Errored BITS Transfer Jobs' -RiskTier 'Low' -Category 'BITS' `
            -Description 'Removes BITS transfer jobs stuck in Error or TransientError state so new update downloads can proceed.' `
            -ManualCommand 'Get-BitsTransfer -AllUsers | Where-Object { $_.JobState -in "Error","TransientError" } | Remove-BitsTransfer' `
            -BackupDescription 'Exports current BITS job list to bits-backup.json.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $jobs = @(& $p.GetBitsJobs)
                ($jobs | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $backupDir 'bits-backup.json') -Encoding UTF8
                $removed = & $p.ClearBitsJobs
                return "Removed $removed stuck/errored BITS job(s)."
            } `
            -Verify {
                param($ctx)
                $p = $ctx.Providers
                $left = @(& $p.GetBitsJobs | Where-Object { $_.JobState -in @('Error', 'TransientError') })
                return [PSCustomObject]@{ Ok = ($left.Count -eq 0); Message = "$($left.Count) errored BITS job(s) remaining." }
            }),

        (New-WUTRemediationAction -Id 'REM-TIME-RESYNC' -Title 'Resynchronize System Clock (w32time)' -RiskTier 'Low' -Category 'System/Time' `
            -Description 'Starts w32time service and forces an immediate NTP resynchronization.' `
            -ManualCommand 'Start-Service w32time; w32tm /resync /force' `
            -BackupDescription 'Records w32tm status prior to resync.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $before = & $p.GetTimeSyncInfo
                if ($before) { $before.RawOutput | Set-Content -LiteralPath (Join-Path $backupDir 'w32tm-before.txt') -Encoding UTF8 }
                & $p.RestartOrStartService -Name 'w32time' -StartupType 'Automatic'
                $r = & $p.InvokeProcess -FilePath 'w32tm.exe' -Arguments '/resync /force' -TimeoutSeconds 20
                return "w32tm /resync exited with code $($r.ExitCode)."
            } `
            -Verify {
                param($ctx)
                $after = & $ctx.Providers.GetTimeSyncInfo
                if ($after -and $after.OffsetSeconds -le 60) {
                    return [PSCustomObject]@{ Ok = $true; Message = "Clock offset now $($after.OffsetSeconds)s." }
                }
                return [PSCustomObject]@{ Ok = $false; Message = 'Clock offset still exceeds 60s or w32tm unavailable.' }
            }),

        (New-WUTRemediationAction -Id 'REM-WINHTTP-BYPASS-WSUS' -Title 'Add WSUS Server to WinHTTP Bypass List' -RiskTier 'Low' -Category 'Proxy/WSUS' `
            -Description "Appends '$wsusHost' to the existing WinHTTP proxy bypass list while preserving all current proxy settings." `
            -ManualCommand "netsh winhttp set proxy proxy-server=`"$(if ($Context -and $Context.ProxyState -and $Context.ProxyState.WinHttpProxy) { Invoke-WUTSanitizeProxyUrl -Value $Context.ProxyState.WinHttpProxy } else { $targetProxyDisplay })`" bypass-list=`"$curBypass;$wsusHost`"" `
            -BackupDescription 'Exports executable netsh winhttp dump rollback file (winhttp-before.netsh) and text snapshot.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $bk = Save-WUTWinHttpDumpBackup -Context $ctx -BackupDir $backupDir
                $wh = $bk.WinHttp
                if (-not $ctx.PolicyState -or [string]::IsNullOrEmpty($ctx.PolicyState.WsusHost)) {
                    throw 'No WSUS host configured to add to bypass list.'
                }
                Assert-WUTNetshSafeValue -Label 'WSUS host' -Value ([string]$ctx.PolicyState.WsusHost) -HostnameOnly
                if ($wh -and -not [string]::IsNullOrEmpty($wh.ProxyServer)) {
                    Assert-WUTNetshSafeValue -Label 'WinHTTP proxy-server' -Value ([string]$wh.ProxyServer)
                }
                $newBypass = if ([string]::IsNullOrEmpty($wh.BypassList)) {
                    "<local>;$($ctx.PolicyState.WsusHost)"
                } elseif ($wh.BypassList -notlike "*$($ctx.PolicyState.WsusHost)*") {
                    "$($wh.BypassList);$($ctx.PolicyState.WsusHost)"
                } else {
                    $wh.BypassList
                }
                Assert-WUTNetshSafeValue -Label 'WinHTTP bypass-list' -Value $newBypass
                $res = & $p.InvokeProcess -FilePath 'netsh.exe' -Arguments "winhttp set proxy proxy-server=`"$($wh.ProxyServer)`" bypass-list=`"$newBypass`"" -TimeoutSeconds 15
                if ($res.ExitCode -ne 0) { throw "netsh failed (exit $($res.ExitCode)): $($res.StdErr)" }
                return "Updated WinHTTP bypass list to '$newBypass'. $($bk.RollbackHint)"
            } `
            -Verify {
                param($ctx)
                $wh = & $ctx.Providers.GetWinHttpProxy
                $ok = ($wh -and $ctx.PolicyState -and $wh.BypassList -like "*$($ctx.PolicyState.WsusHost)*")
                return [PSCustomObject]@{ Ok = $ok; Message = if ($ok) { 'WSUS host confirmed in WinHTTP bypass list.' } else { 'WSUS host not found in updated WinHTTP bypass list.' } }
            }),

        (New-WUTRemediationAction -Id 'REM-WINHTTP-IMPORT' -Title 'Import WinINET (IE) Proxy into WinHTTP' -RiskTier 'Medium' -Category 'Proxy' `
            -Description 'Copies the current user WinINET proxy settings into machine-wide WinHTTP via netsh winhttp import proxy source=ie.' `
            -ManualCommand 'netsh winhttp import proxy source=ie' `
            -BackupDescription 'Exports executable netsh winhttp dump rollback file (winhttp-before.netsh) and text snapshot.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $bk = Save-WUTWinHttpDumpBackup -Context $ctx -BackupDir $backupDir
                $res = & $p.InvokeProcess -FilePath 'netsh.exe' -Arguments 'winhttp import proxy source=ie' -TimeoutSeconds 15
                if ($res.ExitCode -ne 0) { throw "netsh import failed (exit $($res.ExitCode)): $($res.StdErr)" }
                return "Imported IE/WinINET proxy settings into WinHTTP. $($bk.RollbackHint)"
            } `
            -Verify {
                param($ctx)
                $wh = & $ctx.Providers.GetWinHttpProxy
                $ok = ($wh -and $wh.AccessType -ne 'DIRECT')
                return [PSCustomObject]@{ Ok = $ok; Message = "WinHTTP access type is now $($wh.AccessType)." }
            }),

        (New-WUTRemediationAction -Id 'REM-WINHTTP-SET' -Title 'Set Explicit WinHTTP Proxy & Bypass List' -RiskTier 'Medium' -Category 'Proxy' `
            -Description "Configures WinHTTP proxy to '$targetProxyDisplay' (from -TestProxy, baseline config, or WinINET) with <local> bypass." `
            -ManualCommand "netsh winhttp set proxy proxy-server=`"$targetProxyDisplay`" bypass-list=`"<local>`"" `
            -BackupDescription 'Exports executable netsh winhttp dump rollback file (winhttp-before.netsh) and text snapshot.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $bk = Save-WUTWinHttpDumpBackup -Context $ctx -BackupDir $backupDir
                $proxyToSet = if (-not [string]::IsNullOrEmpty($ctx.Options.TestProxyRaw)) { $ctx.Options.TestProxyRaw }
                    elseif ($ctx.Baseline -and -not [string]::IsNullOrEmpty($ctx.Baseline.ExpectedWinHttpProxy)) { $ctx.Baseline.ExpectedWinHttpProxy }
                    elseif ($ctx.ProxyState -and -not [string]::IsNullOrEmpty($ctx.ProxyState.CurrentUserProxy)) { $ctx.ProxyState.CurrentUserProxy }
                    else { throw 'No target proxy URL supplied via -TestProxy, baseline config, or WinINET.' }
                Assert-WUTNetshSafeValue -Label 'WinHTTP proxy-server' -Value ([string]$proxyToSet)
                $bypassList = '<local>'
                if ($ctx.Baseline -and $ctx.Baseline.ExpectedWinHttpBypass.Count -gt 0) {
                    $bypassList = ($ctx.Baseline.ExpectedWinHttpBypass -join ';')
                }
                if ($ctx.PolicyState -and -not [string]::IsNullOrEmpty($ctx.PolicyState.WsusHost) -and $bypassList -notlike "*$($ctx.PolicyState.WsusHost)*") {
                    Assert-WUTNetshSafeValue -Label 'WSUS host' -Value ([string]$ctx.PolicyState.WsusHost) -HostnameOnly
                    $bypassList += ";$($ctx.PolicyState.WsusHost)"
                }
                Assert-WUTNetshSafeValue -Label 'WinHTTP bypass-list' -Value $bypassList
                $res = & $p.InvokeProcess -FilePath 'netsh.exe' -Arguments "winhttp set proxy proxy-server=`"$proxyToSet`" bypass-list=`"$bypassList`"" -TimeoutSeconds 15
                if ($res.ExitCode -ne 0) { throw "netsh set proxy failed (exit $($res.ExitCode)): $($res.StdErr)" }
                return "Set WinHTTP proxy to '$(Invoke-WUTSanitizeProxyUrl -Value $proxyToSet)' with bypass '$bypassList'. $($bk.RollbackHint)"
            } `
            -Verify {
                param($ctx)
                $wh = & $ctx.Providers.GetWinHttpProxy
                $ok = ($wh -and -not [string]::IsNullOrEmpty($wh.ProxyServer))
                return [PSCustomObject]@{ Ok = $ok; Message = "WinHTTP proxy now: $($wh.ProxyServer)" }
            }),

        (New-WUTRemediationAction -Id 'REM-WINHTTP-RESET' -Title 'Reset WinHTTP Proxy to Direct Access' -RiskTier 'Medium' -Category 'Proxy' `
            -Description 'Resets WinHTTP proxy configuration to direct connection (no proxy server).' `
            -ManualCommand 'netsh winhttp reset proxy' `
            -BackupDescription 'Exports executable netsh winhttp dump rollback file (winhttp-before.netsh) and text snapshot.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $bk = Save-WUTWinHttpDumpBackup -Context $ctx -BackupDir $backupDir
                $res = & $p.InvokeProcess -FilePath 'netsh.exe' -Arguments 'winhttp reset proxy' -TimeoutSeconds 15
                if ($res.ExitCode -ne 0) { throw "netsh reset proxy failed: $($res.StdErr)" }
                return "WinHTTP proxy reset to DIRECT. $($bk.RollbackHint)"
            } `
            -Verify {
                param($ctx)
                $wh = & $ctx.Providers.GetWinHttpProxy
                $ok = ($wh -and $wh.AccessType -eq 'DIRECT')
                return [PSCustomObject]@{ Ok = $ok; Message = "WinHTTP access type is now $($wh.AccessType)." }
            }),

        (New-WUTRemediationAction -Id 'REM-WUCACHE-RESET' -Title 'Reset SoftwareDistribution, catroot2 & BITS Queue DB' -RiskTier 'Medium' -Category 'Cache' `
            -Description 'Guards against active servicing (TiWorker/TrustedInstaller) and reparse points, stops WU/BITS/Crypto services, renames SoftwareDistribution, catroot2, and qmgr DB with timestamped .bak suffix, and restarts services.' `
            -ManualCommand 'Stop-Service usosvc,wuauserv,bits,cryptsvc,msiserver -Force; Rename-Item C:\Windows\SoftwareDistribution SoftwareDistribution.bak; Rename-Item C:\Windows\System32\catroot2 catroot2.bak; Start-Service cryptsvc,bits,wuauserv,usosvc' `
            -BackupDescription 'Renames existing folders/DB with .bak timestamp (reversible).' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                # Safety Guard 1: Refuse if active servicing processes are running
                if ($p.ContainsKey('GetActiveServicingProcesses') -and $null -ne $p.GetActiveServicingProcesses) {
                    $activeProcs = @(& $p.GetActiveServicingProcesses)
                    if ($activeProcs.Count -gt 0) {
                        $names = ($activeProcs | ForEach-Object { "$($_.Name) (PID $($_.Id))" }) -join ', '
                        throw "Active Windows servicing process(es) detected: $names. Refusing to reset SoftwareDistribution while servicing is in progress."
                    }
                }
                # Safety Guard 2: Refuse if SoftwareDistribution\DataStore is a reparse point (junction/symlink)
                if ($p.ContainsKey('GetDatastoreInfo') -and $null -ne $p.GetDatastoreInfo) {
                    $dsInfo = & $p.GetDatastoreInfo
                    if ($dsInfo -and $dsInfo.IsReparsePoint) {
                        throw "SoftwareDistribution\DataStore is a reparse point/junction; refusing automated cache rename to prevent unintended target modification."
                    }
                }

                $stamp = (Get-Date).ToString('yyyyMMddHHmmss')
                $isLegacy = ($ctx.OSInfo -and $ctx.OSInfo.IsServer2012R2)
                if (-not $isLegacy) {
                    $null = & $p.InvokeProcess -FilePath 'net.exe' -Arguments 'stop usosvc' -TimeoutSeconds 30
                }
                $null = & $p.InvokeProcess -FilePath 'net.exe' -Arguments 'stop wuauserv' -TimeoutSeconds 30
                $null = & $p.InvokeProcess -FilePath 'net.exe' -Arguments 'stop bits' -TimeoutSeconds 30
                $null = & $p.InvokeProcess -FilePath 'net.exe' -Arguments 'stop cryptsvc' -TimeoutSeconds 30
                $null = & $p.InvokeProcess -FilePath 'net.exe' -Arguments 'stop msiserver' -TimeoutSeconds 30

                # Safety Guard 3: TOCTOU recheck for active servicing processes right before rename
                if ($p.ContainsKey('GetActiveServicingProcesses') -and $null -ne $p.GetActiveServicingProcesses) {
                    $recheckProcs = @(& $p.GetActiveServicingProcesses)
                    if ($recheckProcs.Count -gt 0) {
                        $names = ($recheckProcs | ForEach-Object { "$($_.Name) (PID $($_.Id))" }) -join ', '
                        & $p.RestartOrStartService -Name 'cryptsvc' -StartupType ''
                        & $p.RestartOrStartService -Name 'bits' -StartupType ''
                        & $p.RestartOrStartService -Name 'wuauserv' -StartupType ''
                        if (-not $isLegacy) { & $p.RestartOrStartService -Name 'usosvc' -StartupType '' }
                        throw "TOCTOU guard triggered: servicing process(es) started before rename ($names). Services restored; cache not modified."
                    }
                }

                if (& $p.TestFilePath 'C:\Windows\SoftwareDistribution') {
                    & $p.RenamePath -Path 'C:\Windows\SoftwareDistribution' -NewName "SoftwareDistribution.bak.$stamp"
                }
                if (& $p.TestFilePath 'C:\Windows\System32\catroot2') {
                    & $p.RenamePath -Path 'C:\Windows\System32\catroot2' -NewName "catroot2.bak.$stamp"
                }
                foreach ($qmgr in @('C:\ProgramData\Microsoft\Network\Downloader\qmgr.db', 'C:\ProgramData\Microsoft\Network\Downloader\qmgr0.dat', 'C:\ProgramData\Microsoft\Network\Downloader\qmgr1.dat')) {
                    if (& $p.TestFilePath $qmgr) {
                        $leaf = Split-Path -Leaf $qmgr
                        & $p.RenamePath -Path $qmgr -NewName "${leaf}.bak.$stamp"
                    }
                }
                & $p.RestartOrStartService -Name 'cryptsvc' -StartupType ''
                & $p.RestartOrStartService -Name 'bits' -StartupType ''
                & $p.RestartOrStartService -Name 'wuauserv' -StartupType ''
                if (-not $isLegacy) {
                    & $p.RestartOrStartService -Name 'usosvc' -StartupType ''
                }

                # Poll briefly for DataStore.edb recreation
                $dbRecreated = $false
                $maxPolls = if ($ctx.IsDefaultProviders) { 5 } else { 1 }
                for ($i = 0; $i -lt $maxPolls; $i++) {
                    if (& $p.TestFilePath 'C:\Windows\SoftwareDistribution\DataStore\DataStore.edb') {
                        $dbRecreated = $true
                        break
                    }
                    if ($ctx.IsDefaultProviders -and $i -lt ($maxPolls - 1)) {
                        Start-Sleep -Seconds 1
                    }
                }
                return "Renamed SoftwareDistribution, catroot2, and present BITS DB with suffix .bak.$stamp and restarted services. DataStore.edb recreated: $dbRecreated."
            } `
            -Verify {
                param($ctx)
                $p = $ctx.Providers
                $wu = & $p.GetServiceInfo 'wuauserv'
                $ok = ($wu -and ([string]$wu.Status).ToLowerInvariant() -eq 'running')
                $dbExists = (& $p.TestFilePath 'C:\Windows\SoftwareDistribution\DataStore\DataStore.edb')
                return [PSCustomObject]@{ Ok = $ok; Message = "wuauserv status: $(if ($wu) { $wu.Status } else { 'unknown' }); DataStore.edb present: $dbExists." }
            }),

        (New-WUTRemediationAction -Id 'REM-WSUS-RESETID' -Title 'Reset WSUS SusClientId & Trigger Re-Authorization' -RiskTier 'Medium' -Category 'WSUS' `
            -Description 'Clears SusClientId/SusClientIdValidation registry values and triggers WSUS resetauthorization + UsoClient StartScan (2016+).' `
            -ManualCommand 'Remove-ItemProperty HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate -Name SusClientId,SusClientIdValidation -EA SilentlyContinue; Restart-Service wuauserv; wuauclt /resetauthorization /detectnow; UsoClient StartScan' `
            -BackupDescription 'Exports current SusClientId values to wsus-id-backup.json.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $reg = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'
                if ($reg) { ($reg | ConvertTo-Json -Depth 3) | Set-Content -LiteralPath (Join-Path $backupDir 'wsus-id-backup.json') -Encoding UTF8 }
                & $p.SetRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' -Name 'SusClientId' -Value '' -Type 'String'
                & $p.SetRegistryValue -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate' -Name 'SusClientIdValidation' -Value '' -Type 'String'
                & $p.RestartOrStartService -Name 'wuauserv' -StartupType ''
                $null = & $p.InvokeProcess -FilePath 'wuauclt.exe' -Arguments '/resetauthorization /detectnow' -TimeoutSeconds 15
                if (-not ($ctx.OSInfo -and $ctx.OSInfo.IsServer2012R2)) {
                    $null = & $p.InvokeProcess -FilePath 'UsoClient.exe' -Arguments 'StartScan' -TimeoutSeconds 15
                }
                return 'Cleared SusClientId & SusClientIdValidation and triggered WSUS re-authorization/scan.'
            } `
            -Verify {
                param($ctx)
                return [PSCustomObject]@{ Ok = $true; Message = 'SusClientId reset triggered; allow several minutes for WSUS re-registration.' }
            }),

        (New-WUTRemediationAction -Id 'REM-TLS12-ENABLE' -Title 'Enable TLS 1.2 for Schannel, WinHTTP (x64/x86) & .NET' -RiskTier 'High' -Category 'TLS/SSL' `
            -Description 'Writes standard Microsoft TLS 1.2 Client registry keys (Schannel Enabled=1, DefaultSecureProtocols=0xA80, SchUseStrongCrypto=1). Reboot required.' `
            -ManualCommand 'reg add "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp" /v DefaultSecureProtocols /t REG_DWORD /d 0x00000A80 /f (plus WOW6432Node, Schannel TLS 1.2 Client, .NET SchUseStrongCrypto=1)' `
            -BackupDescription 'Exports existing TLS/WinHTTP/.NET registry values to tls12-backup.json.' `
            -RequiresReboot $true `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $paths = @(
                    'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client',
                    'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp',
                    'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319'
                )
                $backup = @{}
                foreach ($rp in $paths) { $backup[$rp] = (& $p.GetRegistryValues $rp) }
                ($backup | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath (Join-Path $backupDir 'tls12-backup.json') -Encoding UTF8

                & $p.SetRegistryValue -Path $paths[0] -Name 'Enabled' -Value 1 -Type 'DWord'
                & $p.SetRegistryValue -Path $paths[0] -Name 'DisabledByDefault' -Value 0 -Type 'DWord'
                & $p.SetRegistryValue -Path $paths[1] -Name 'DefaultSecureProtocols' -Value 0x00000A80 -Type 'DWord'
                & $p.SetRegistryValue -Path $paths[2] -Name 'DefaultSecureProtocols' -Value 0x00000A80 -Type 'DWord'
                & $p.SetRegistryValue -Path $paths[3] -Name 'SchUseStrongCrypto' -Value 1 -Type 'DWord'
                & $p.SetRegistryValue -Path $paths[4] -Name 'SchUseStrongCrypto' -Value 1 -Type 'DWord'
                return 'Enabled TLS 1.2 across Schannel, WinHTTP (x64/x86), and .NET Framework. Reboot recommended.'
            } `
            -Verify {
                param($ctx)
                $p = $ctx.Providers
                $w64 = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'
                $ok = ($w64 -and $w64.ContainsKey('DefaultSecureProtocols') -and (([int]$w64['DefaultSecureProtocols'] -band 0x800) -ne 0))
                return [PSCustomObject]@{ Ok = $ok; Message = if ($ok) { 'TLS 1.2 registry keys verified (reboot required to activate).' } else { 'TLS 1.2 WinHTTP key verification failed.' } }
            }),

        (New-WUTRemediationAction -Id 'REM-DISM-RESTORE' -Title 'Repair Component Store (DISM /RestoreHealth)' -RiskTier 'High' -Category 'Servicing/CBS' `
            -Description 'Runs DISM /Online /Cleanup-Image /RestoreHealth (may take 10-30 minutes and requires WU or local repair source).' `
            -ManualCommand 'DISM.exe /Online /Cleanup-Image /RestoreHealth' `
            -BackupDescription 'DISM logs changes to C:\Windows\Logs\DISM\dism.log.' `
            -RequiresReboot $true `
            -Execute {
                param($ctx, $backupDir)
                $res = & $ctx.Providers.InvokeProcess -FilePath 'dism.exe' -Arguments '/Online /Cleanup-Image /RestoreHealth' -TimeoutSeconds 1200
                if ($res.ExitCode -ne 0) { throw "DISM RestoreHealth exited with code $($res.ExitCode): $($res.StdErr)" }
                return 'DISM /RestoreHealth completed successfully.'
            } `
            -Verify {
                param($ctx)
                $chk = & $ctx.Providers.InvokeProcess -FilePath 'dism.exe' -Arguments '/Online /Cleanup-Image /CheckHealth' -TimeoutSeconds 60
                $ok = ($chk.ExitCode -eq 0 -and $chk.StdOut -match '(?i)no component store corruption detected')
                return [PSCustomObject]@{ Ok = $ok; Message = if ($ok) { 'DISM /CheckHealth now reports healthy store.' } else { 'DISM /CheckHealth did not confirm clean store.' } }
            }),

        (New-WUTRemediationAction -Id 'REM-SFC-SCAN' -Title 'System File Checker (sfc /scannow)' -RiskTier 'High' -Category 'Servicing/CBS' `
            -Description 'Scans and repairs protected Windows system files.' `
            -ManualCommand 'sfc.exe /scannow' `
            -BackupDescription 'Results logged to C:\Windows\Logs\CBS\CBS.log.' `
            -RequiresReboot $true `
            -Execute {
                param($ctx, $backupDir)
                $res = & $ctx.Providers.InvokeProcess -FilePath 'sfc.exe' -Arguments '/scannow' -TimeoutSeconds 900
                if ($res.ExitCode -ne 0) { throw "sfc /scannow exited with code $($res.ExitCode)." }
                return 'sfc /scannow completed.'
            } `
            -Verify {
                param($ctx)
                return [PSCustomObject]@{ Ok = $true; Message = 'Review C:\Windows\Logs\CBS\CBS.log for repaired files.' }
            }),

        (New-WUTRemediationAction -Id 'REM-WU-REREGISTER' -Title 'Re-Register Windows Update DLLs' -RiskTier 'High' -Category 'Services' `
            -Description 'Re-registers core Windows Update / Crypto / BITS COM DLLs (regsvr32 /s). Usually only needed when WUA COM fails.' `
            -ManualCommand 'regsvr32.exe /s wuaueng.dll wups.dll wups2.dll wuwebv.dll qmgr.dll cryptdlg.dll softpub.dll wintrust.dll' `
            -BackupDescription 'No destructive file changes; DLL registration refreshed in-place.' `
            -RequiresReboot $true `
            -Execute {
                param($ctx, $backupDir)
                $dlls = @('wuaueng.dll', 'wups.dll', 'wups2.dll', 'wuwebv.dll', 'qmgr.dll', 'cryptdlg.dll', 'softpub.dll', 'wintrust.dll')
                foreach ($d in $dlls) {
                    $null = & $ctx.Providers.InvokeProcess -FilePath 'regsvr32.exe' -Arguments "/s $d" -TimeoutSeconds 15
                }
                return "Re-registered $($dlls.Count) Windows Update/Crypto DLLs."
            } `
            -Verify {
                param($ctx)
                return [PSCustomObject]@{ Ok = $true; Message = 'DLL re-registration executed.' }
            }),

        (New-WUTRemediationAction -Id 'REM-WUA-RESET-SDDL' -Title 'Reset Default Security Descriptor (SDDL) on wuauserv & bits' -RiskTier 'High' -Category 'Permissions' `
            -Description 'Restores Microsoft default service SDDL ACLs for wuauserv and bits when SYSTEM/Admins are locked out.' `
            -ManualCommand 'sc.exe sdset wuauserv D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWRPWPDTLOCRRC;;;PU); sc.exe sdset bits D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWRPWPDTLOCRRC;;;PU)' `
            -BackupDescription 'Saves existing sc sdshow output to sddl-backup.txt.' `
            -RequiresReboot $false `
            -Execute {
                param($ctx, $backupDir)
                $p = $ctx.Providers
                $wInfo = & $p.GetServiceInfo 'wuauserv'
                $bInfo = & $p.GetServiceInfo 'bits'
                "wuauserv=$($wInfo.Sddl)`r`nbits=$($bInfo.Sddl)" | Set-Content -LiteralPath (Join-Path $backupDir 'sddl-backup.txt') -Encoding UTF8
                $wuaSddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;AU)(A;;CCLCSWRPWPDTLOCRRC;;;PU)'
                $bitsSddl = 'D:(A;CI;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLOCRRC;;;IU)(A;;CCLCSWLOCRRC;;;SU)'
                $r1 = & $p.InvokeProcess -FilePath 'sc.exe' -Arguments "sdset wuauserv $wuaSddl" -TimeoutSeconds 15
                $r2 = & $p.InvokeProcess -FilePath 'sc.exe' -Arguments "sdset bits $bitsSddl" -TimeoutSeconds 15
                if ($r1.ExitCode -ne 0 -or $r2.ExitCode -ne 0) { throw "sc sdset failed (wuauserv=$($r1.ExitCode), bits=$($r2.ExitCode))." }
                return 'Restored default SDDL on wuauserv and bits.'
            } `
            -Verify {
                param($ctx)
                $w = & $ctx.Providers.GetServiceInfo 'wuauserv'
                $ok = ($w -and $w.Sddl -match 'SY')
                return [PSCustomObject]@{ Ok = $ok; Message = if ($ok) { 'wuauserv SDDL now grants LocalSystem (SY).' } else { 'wuauserv SDDL verification failed.' } }
            })
    )
}

function Invoke-WUTRemediation {
    param(
        [Parameter(Mandatory = $true)][object]$Context,
        [string[]]$RemediationIds = @(),
        [switch]$WhatIfMode,
        [switch]$InteractivePrompt,
        [switch]$AutoApproveLowRisk,
        [switch]$Force
    )

    if (-not $Context.IsElevated -and -not $WhatIfMode) {
        $msg = 'Remediation refused: Administrator elevation is required to modify system settings. Run with -WhatIf to preview safely.'
        $Context.Warnings.Add($msg)
        $Context.RemediationOutcomes.Add((New-WUTRemediationOutcome -Id 'ELEVATION-REQUIRED' -Title 'Remediation Authorization Check' `
            -RiskTier 'High' -ActionTaken 'Skipped' -Details $msg))
        return
    }

    $catalog = Get-WUTRemediationCatalog -Context $Context
    $catalogMap = @{}
    foreach ($item in $catalog) { $catalogMap[$item.Id] = $item }

    # Determine candidate remediation IDs
    $targetIds = @()
    if ($RemediationIds -and $RemediationIds.Count -gt 0) {
        $targetIds = @($RemediationIds | Select-Object -Unique)
    } else {
        $seen = @{}
        foreach ($rc in $Context.RootCauses) {
            foreach ($rid in $rc.RemediationIds) {
                if (-not $seen.ContainsKey($rid)) {
                    $seen[$rid] = $true
                    $targetIds += $rid
                }
            }
        }
    }

    if ($targetIds.Count -eq 0) {
        return
    }

    # Prepare backup folder (even for WhatIf note the planned location)
    $backupRoot = Join-Path (Split-Path $Context.Options.OutputPath -Parent) 'WU-T_Backups'
    if ([string]::IsNullOrEmpty((Split-Path $Context.Options.OutputPath -Parent))) {
        $backupRoot = Join-Path (Get-Location).Path 'WU-T_Backups'
    }
    $backupDir = Join-Path $backupRoot ("$($Context.Hostname)_$($Context.RunId)")
    if (-not $WhatIfMode -and -not (Test-Path -LiteralPath $backupDir)) {
        $null = New-Item -ItemType Directory -Path $backupDir -Force
    }

    $anyApplied = $false
    $rebootRec = $false
    $auditLines = New-Object System.Collections.Generic.List[string]
    $skipAll = $false

    foreach ($rid in $targetIds) {
        if (-not $catalogMap.ContainsKey($rid)) {
            $Context.RemediationOutcomes.Add((New-WUTRemediationOutcome -Id $rid -Title 'Unknown Remediation ID' `
                -RiskTier 'Low' -ActionTaken 'Skipped' -Details "ID '$rid' not found in remediation catalog."))
            continue
        }

        $action = $catalogMap[$rid]
        if ($skipAll) {
            $Context.RemediationOutcomes.Add((New-WUTRemediationOutcome -Id $action.Id -Title $action.Title `
                -RiskTier $action.RiskTier -ActionTaken 'Skipped' -Details 'Skipped by user (Skip All).'))
            continue
        }

        # Decide whether to preview (WhatIf), prompt, auto-run, or skip
        $runNow = $false
        $previewOnly = [bool]$WhatIfMode

        if ($previewOnly) {
            $Context.RemediationOutcomes.Add((New-WUTRemediationOutcome -Id $action.Id -Title $action.Title `
                -RiskTier $action.RiskTier -ActionTaken 'WhatIf' -BackupPath $backupDir `
                -RebootRecommended $action.RequiresReboot `
                -Details "DRY-RUN: Would execute '$($action.ManualCommand)'. Backup plan: $($action.BackupDescription)"))
            $auditLines.Add("[$((Get-Date).ToUniversalTime().ToString('o'))] WHATIF $($action.Id) ($($action.RiskTier)): $($action.Title)")
            continue
        }

        if ($InteractivePrompt) {
            Write-Host ''
            Write-Host "[$($action.RiskTier) RISK] $($action.Id): $($action.Title)" -ForegroundColor $(if ($action.RiskTier -eq 'High') { 'Red' } elseif ($action.RiskTier -eq 'Medium') { 'Yellow' } else { 'Cyan' })
            Write-Host "  Action : $($action.Description)"
            Write-Host "  Backup : $($action.BackupDescription)"
            if ($action.RequiresReboot) { Write-Host '  Note   : Reboot recommended after apply (WU-T NEVER auto-reboots).' -ForegroundColor Yellow }
            $resp = Read-Host '  Proceed? [Y]es / [N]o / [W]hatIf / [S]kip all'
            if ($null -eq $resp) { $resp = '' }
            switch -Regex ($resp) {
                '^(?i)y' { $runNow = $true }
                '^(?i)w' {
                    $Context.RemediationOutcomes.Add((New-WUTRemediationOutcome -Id $action.Id -Title $action.Title `
                        -RiskTier $action.RiskTier -ActionTaken 'WhatIf' -BackupPath $backupDir `
                        -Details "DRY-RUN: $($action.ManualCommand)"))
                    continue
                }
                '^(?i)s' {
                    $skipAll = $true
                    $Context.RemediationOutcomes.Add((New-WUTRemediationOutcome -Id $action.Id -Title $action.Title `
                        -RiskTier $action.RiskTier -ActionTaken 'Skipped' -Details 'Skipped by user.'))
                    continue
                }
                default {
                    $Context.RemediationOutcomes.Add((New-WUTRemediationOutcome -Id $action.Id -Title $action.Title `
                        -RiskTier $action.RiskTier -ActionTaken 'Skipped' -Details 'Declined by user.'))
                    continue
                }
            }
        } elseif ($Force -and $RemediationIds -and ($RemediationIds -contains $action.Id)) {
            $runNow = $true
        } elseif ($AutoApproveLowRisk -and $action.RiskTier -eq 'Low') {
            $runNow = $true
        } else {
            $Context.RemediationOutcomes.Add((New-WUTRemediationOutcome -Id $action.Id -Title $action.Title `
                -RiskTier $action.RiskTier -ActionTaken 'Skipped' `
                -Details "Requires approval (Risk=$($action.RiskTier)). Use -Interactive, -AutoApproveLowRisk (for Low), or -RemediationIds $($action.Id) -Force."))
            continue
        }

        if ($runNow) {
            try {
                $detailMsg = [string](& $action.Execute $Context $backupDir)
                $verifyResult = $null
                $verifiedOk = $null
                $verifyMsg = ''
                if ($null -ne $action.Verify) {
                    $verifyResult = & $action.Verify $Context
                    if ($null -ne $verifyResult) {
                        $verifiedOk = [bool]$verifyResult.Ok
                        $verifyMsg = [string]$verifyResult.Message
                    }
                }
                $anyApplied = $true
                if ($action.RequiresReboot) { $rebootRec = $true }
                $outcome = New-WUTRemediationOutcome -Id $action.Id -Title $action.Title -RiskTier $action.RiskTier `
                    -ActionTaken 'Applied' -BackupPath $backupDir -Verified $verifiedOk -VerificationMessage $verifyMsg `
                    -RebootRecommended $action.RequiresReboot -Details $detailMsg
                $Context.RemediationOutcomes.Add($outcome)
                $auditLines.Add("[$($outcome.Timestamp)] APPLIED $($action.Id) ($($action.RiskTier)) Verified=$verifiedOk RebootRec=$($action.RequiresReboot) :: $detailMsg | $verifyMsg")
            } catch {
                $outcome = New-WUTRemediationOutcome -Id $action.Id -Title $action.Title -RiskTier $action.RiskTier `
                    -ActionTaken 'Failed' -BackupPath $backupDir -Verified $false -Details $_.Exception.Message
                $Context.RemediationOutcomes.Add($outcome)
                $auditLines.Add("[$($outcome.Timestamp)] FAILED $($action.Id) :: $($_.Exception.Message)")
            }
        }
    }

    # Write remediation audit files when backup directory exists (always serialize JSON as an array)
    if (-not $WhatIfMode -and (Test-Path -LiteralPath $backupDir)) {
        (ConvertTo-Json -InputObject @($Context.RemediationOutcomes.ToArray()) -Depth 5) | Set-Content -LiteralPath (Join-Path $backupDir 'remediation-audit.json') -Encoding UTF8
        $auditLines | Set-Content -LiteralPath (Join-Path $backupDir 'remediation-audit.log') -Encoding UTF8
    }

    # Set exit code 3 when remediation was applied (and never auto-reboot)
    if ($anyApplied) {
        $Context.ExitCode = 3
        if ($rebootRec) {
            $Context.Warnings.Add('One or more applied remediations recommend a system reboot. WU-T NEVER auto-reboots; schedule a maintenance window reboot.')
        }
    }
}
