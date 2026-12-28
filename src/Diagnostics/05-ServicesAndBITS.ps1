# WU-T Diagnostic Module 05: Core Services, SDDL Sanity, and BITS Queue/Database

function Invoke-WUTDiagServicesAndBITS {
    param([Parameter(Mandatory = $true)][object]$Context)

    $p = $Context.Providers
    $isLegacy = ($Context.OSInfo -and $Context.OSInfo.IsServer2012R2)

    $requiredServices = @('wuauserv', 'bits', 'cryptsvc', 'trustedinstaller', 'msiserver', 'w32time')
    if (-not $isLegacy) {
        $requiredServices += @('usosvc', 'dosvc')
    }

    $disabledSvcs = @()
    $hungSvcs = @()
    $stoppedCritical = @()
    $serviceSnapshots = @()
    $sddlWarnings = @()

    $serviceMap = @{}
    if ($p.ContainsKey('GetServicesInfo') -and $null -ne $p.GetServicesInfo) {
        $fetched = & $p.GetServicesInfo $requiredServices
        if ($null -ne $fetched) { $serviceMap = $fetched }
    }

    foreach ($svcName in $requiredServices) {
        $info = if ($serviceMap.ContainsKey($svcName)) { $serviceMap[$svcName] } else { & $p.GetServiceInfo $svcName }
        if ($null -eq $info) {
            if ($svcName -in @('wuauserv', 'bits', 'cryptsvc', 'trustedinstaller')) {
                $stoppedCritical += "$svcName (missing)"
            }
            continue
        }
        $serviceSnapshots += $info

        $startLower = ([string]$info.StartType).ToLowerInvariant()
        $statusLower = ([string]$info.Status).ToLowerInvariant()

        if ($startLower -eq 'disabled' -and $svcName -in @('wuauserv', 'bits', 'cryptsvc', 'trustedinstaller', 'msiserver', 'usosvc', 'w32time')) {
            $disabledSvcs += $svcName
        }
        if ($statusLower -match 'pending') {
            $hungSvcs += "$svcName ($($info.Status))"
        } elseif ($svcName -in @('cryptsvc', 'wuauserv') -and $statusLower -ne 'running' -and $startLower -ne 'disabled' -and $startLower -ne 'manual') {
            $stoppedCritical += "$svcName ($($info.Status))"
        }

        # Check non-zero crash exit codes on stopped wuauserv / bits
        if ($svcName -in @('wuauserv', 'bits') -and $statusLower -eq 'stopped') {
            $w32 = if ($info.PSObject.Properties['Win32ExitCode'] -and $null -ne $info.Win32ExitCode) { [int64]$info.Win32ExitCode } else { [int64]0 }
            $svcExit = if ($info.PSObject.Properties['ServiceSpecificExitCode'] -and $null -ne $info.ServiceSpecificExitCode) { [int64]$info.ServiceSpecificExitCode } else { [int64]0 }
            if ($w32 -ne 0 -or $svcExit -ne 0) {
                $stoppedCritical += "$svcName exited non-zero (Win32=$w32, SvcExit=$svcExit)"
            }
        }

        # Check SDDL sanity on wuauserv and bits (looks for missing SYSTEM/SY ace)
        if ($svcName -in @('wuauserv', 'bits') -and -not [string]::IsNullOrEmpty($info.Sddl)) {
            if ($info.Sddl -notmatch 'SY') {
                $sddlWarnings += "$svcName SDDL appears abnormal (missing SY / LocalSystem ACE)."
            }
        }
    }

    # Check SVC-001: Required Update Services
    if ($disabledSvcs.Count -gt 0 -or $hungSvcs.Count -gt 0) {
        $parts = @()
        if ($disabledSvcs.Count -gt 0) { $parts += "Disabled: $($disabledSvcs -join ', ')" }
        if ($hungSvcs.Count -gt 0) { $parts += "Hung: $($hungSvcs -join ', ')" }
        $errCodes = if ($disabledSvcs.Count -gt 0) { @('0x80070422') } else { @('0x8007041d') }
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SVC-001' -Category 'Services/BITS' `
            -Name 'Windows Update Core Services' -Status 'Critical' `
            -Summary ("Service issues blocking Windows Update: " + ($parts -join '; ')) `
            -Evidence @{ Disabled = $disabledSvcs; Hung = $hungSvcs; Services = $serviceSnapshots } `
            -ErrorCodes $errCodes -RemediationIds @('REM-SVC-REPAIR'))
    } elseif ($stoppedCritical.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SVC-001' -Category 'Services/BITS' `
            -Name 'Windows Update Core Services' -Status 'Warning' `
            -Summary ("Service(s) not running: " + ($stoppedCritical -join ', ')) `
            -Evidence @{ Stopped = $stoppedCritical } -RemediationIds @('REM-SVC-REPAIR'))
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SVC-001' -Category 'Services/BITS' `
            -Name 'Windows Update Core Services' -Status 'Pass' `
            -Summary "All $($serviceSnapshots.Count) core update services are properly configured and healthy." `
            -Evidence @{ Services = $serviceSnapshots })
    }

    # Check SVC-002: Service SDDL permissions
    if ($sddlWarnings.Count -gt 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SVC-002' -Category 'Services/BITS' `
            -Name 'Service Security Descriptor (SDDL)' -Status 'Fail' `
            -Summary ($sddlWarnings -join ' ') -ErrorCodes @('0x80070005') -RemediationIds @('REM-WUA-RESET-SDDL'))
    }

    # Check BITS Transfer Queue
    $jobs = @(& $p.GetBitsJobs)
    $errorJobs = @($jobs | Where-Object { $_.JobState -in @('Error', 'TransientError') })
    $bitsErrorCodes = @()
    foreach ($ej in $errorJobs) {
        if (-not [string]::IsNullOrEmpty($ej.ErrorCode)) {
            $bitsErrorCodes += (ConvertTo-WUTCanonicalErrorCode -Code ([string]$ej.ErrorCode))
        }
        $bitsErrorCodes += (Extract-WUTErrorCodesFromText -Text ([string]$ej.ErrorDesc))
    }
    $bitsErrorCodes = @($bitsErrorCodes | Select-Object -Unique)

    if ($errorJobs.Count -gt 0) {
        $sampleDesc = ($errorJobs | Select-Object -First 3 | ForEach-Object { "$($_.DisplayName) [$($_.JobState): $($_.ErrorCode)]" }) -join '; '
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SVC-003' -Category 'Services/BITS' `
            -Name 'BITS Transfer Queue' -Status 'Fail' `
            -Summary "$($errorJobs.Count) stuck/errored BITS transfer job(s): $sampleDesc" `
            -Evidence @{ ErrorJobCount = $errorJobs.Count; TotalJobs = $jobs.Count; Jobs = $errorJobs } `
            -ErrorCodes $bitsErrorCodes -RemediationIds @('REM-BITS-CLEAR'))
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SVC-003' -Category 'Services/BITS' `
            -Name 'BITS Transfer Queue' -Status 'Pass' `
            -Summary "No stuck or errored BITS jobs ($($jobs.Count) total active/queued).")
    }

    # Check BITS database file existence
    $bitsDbFiles = if ($isLegacy) {
        @('C:\ProgramData\Microsoft\Network\Downloader\qmgr0.dat', 'C:\ProgramData\Microsoft\Network\Downloader\qmgr1.dat')
    } else {
        @('C:\ProgramData\Microsoft\Network\Downloader\qmgr.db')
    }
    $foundDb = @()
    foreach ($f in $bitsDbFiles) {
        if (& $p.TestFilePath $f) { $foundDb += $f }
    }
    Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SVC-004' -Category 'Services/BITS' `
        -Name 'BITS Downloader Database' -Status $(if ($foundDb.Count -gt 0) { 'Pass' } else { 'Info' }) `
        -Summary $(if ($foundDb.Count -gt 0) { "Found BITS database: $($foundDb -join ', ')" } else { 'BITS database not yet created (created on first BITS transfer).' }))

    $Context.ServicesState = [PSCustomObject]@{
        Services        = $serviceSnapshots
        Disabled        = $disabledSvcs
        Hung            = $hungSvcs
        SddlWarnings    = $sddlWarnings
        BitsJobs        = $jobs
        BitsErrorJobs   = $errorJobs
        BitsErrorCodes  = $bitsErrorCodes
    }

    $Context.RawArtifacts['services-and-bits.json'] = $Context.ServicesState
}
