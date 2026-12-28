# WU-T Diagnostic Module 06: Storage, WinRE Partition, Pending Reboot, DISM Health & Patch Age

function Invoke-WUTDiagStorageAndServicing {
    param([Parameter(Mandatory = $true)][object]$Context)

    $p = $Context.Providers
    $sysDriveLetter = if ($env:SystemDrive) { $env:SystemDrive } else { 'C:' }
    $disks = @(& $p.GetDiskSpace)
    $sysDisk = $disks | Where-Object { $_.Drive -ieq $sysDriveLetter } | Select-Object -First 1
    if ($null -eq $sysDisk -and $disks.Count -gt 0) { $sysDisk = $disks[0] }

    # Check 1: System Drive Free Space
    $sysFreeGB = if ($sysDisk) { [double]$sysDisk.FreeGB } else { -1 }
    $sysFreePct = if ($sysDisk) { [double]$sysDisk.FreePct } else { 0 }
    if ($sysDisk) {
        if ($sysFreeGB -lt 2) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-001' -Category 'Storage/Servicing' `
                -Name 'System Drive Free Space' -Status 'Critical' `
                -Summary "Critically low disk space on $($sysDisk.Drive): ${sysFreeGB} GB free (${sysFreePct}%)." `
                -ErrorCodes @('0x80070070'))
        } elseif ($sysFreeGB -lt 10) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-001' -Category 'Storage/Servicing' `
                -Name 'System Drive Free Space' -Status 'Warning' `
                -Summary "Low disk space on $($sysDisk.Drive): ${sysFreeGB} GB free (${sysFreePct}%). Recommend >=10 GB for cumulative updates." `
                -ErrorCodes @('0x80070070'))
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-001' -Category 'Storage/Servicing' `
                -Name 'System Drive Free Space' -Status 'Pass' `
                -Summary "$($sysDisk.Drive) has ${sysFreeGB} GB free (${sysFreePct}%).")
        }
    }

    # Check 2: SoftwareDistribution, DataStore.edb, Reparse Point & ESE Logs
    $sdBytes = [int64](& $p.GetDirectorySize 'C:\Windows\SoftwareDistribution')
    $sdGB = [math]::Round($sdBytes / 1GB, 2)
    $dsInfo = $null
    if ($p.ContainsKey('GetDatastoreInfo') -and $null -ne $p.GetDatastoreInfo) {
        $dsInfo = & $p.GetDatastoreInfo
    }
    $dataStoreExists = if ($null -ne $dsInfo) { [bool]$dsInfo.DatabaseExists } else { [bool](& $p.TestFilePath 'C:\Windows\SoftwareDistribution\DataStore\DataStore.edb') }
    $dsReparse = if ($null -ne $dsInfo) { [bool]$dsInfo.IsReparsePoint } else { $false }
    if ($dsReparse) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-002' -Category 'Storage/Servicing' `
            -Name 'SoftwareDistribution & DataStore' -Status 'Warning' `
            -Summary "SoftwareDistribution\DataStore is a reparse point/junction (${sdGB} GB). Investigate before any cache reset." `
            -Evidence @{ SizeGB = $sdGB; DataStoreExists = $dataStoreExists; IsReparsePoint = $true; EseLogCount = $dsInfo.EseLogCount; LatestEseLog = $dsInfo.LatestEseLog })
    } elseif ($sdGB -gt 5) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-002' -Category 'Storage/Servicing' `
            -Name 'SoftwareDistribution Cache Size' -Status 'Warning' `
            -Summary "SoftwareDistribution cache is bloated (${sdGB} GB). Consider resetting update cache." `
            -Evidence @{ SizeGB = $sdGB; DataStoreExists = $dataStoreExists; EseLogCount = $(if ($dsInfo) { $dsInfo.EseLogCount } else { 0 }) } `
            -RemediationIds @('REM-WUCACHE-RESET'))
    } else {
        $eseNote = if ($dsInfo) { ", ESE logs: $($dsInfo.EseLogCount)" } else { '' }
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-002' -Category 'Storage/Servicing' `
            -Name 'SoftwareDistribution Cache Size' -Status 'Pass' `
            -Summary "SoftwareDistribution size is ${sdGB} GB (DataStore.edb present: ${dataStoreExists}${eseNote})." `
            -Evidence @{ SizeGB = $sdGB; DataStoreExists = $dataStoreExists; IsReparsePoint = $false; EseLogCount = $(if ($dsInfo) { $dsInfo.EseLogCount } else { 0 }); LatestEseLog = $(if ($dsInfo) { $dsInfo.LatestEseLog } else { '' }) })
    }

    # Check 3: WinRE / System Reserved Partition Space (KB5034439 / 0x80070643 / 0x800f0922)
    $winre = & $p.GetWinREInfo
    $winreLow = $false
    if ($null -ne $winre) {
        if ([double]$winre.FreeMB -lt 100) {
            $winreLow = $true
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-003' -Category 'Storage/Servicing' `
                -Name 'WinRE / System Reserved Partition' -Status 'Critical' `
                -Summary "$($winre.Label) has only $($winre.FreeMB) MB free (of $($winre.SizeMB) MB). High risk of 0x80070643 / 0x800f0922!" `
                -Details 'WinRE / KB5034439 servicing updates require at least 250 MB free on the recovery partition.' `
                -Evidence @{ Label = $winre.Label; FreeMB = $winre.FreeMB; SizeMB = $winre.SizeMB } `
                -ErrorCodes @('0x80070643', '0x800f0922'))
        } elseif ([double]$winre.FreeMB -lt 250) {
            $winreLow = $true
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-003' -Category 'Storage/Servicing' `
                -Name 'WinRE / System Reserved Partition' -Status 'Warning' `
                -Summary "$($winre.Label) has $($winre.FreeMB) MB free (<250 MB recommended for WinRE updates)." `
                -Evidence @{ Label = $winre.Label; FreeMB = $winre.FreeMB; SizeMB = $winre.SizeMB } `
                -ErrorCodes @('0x80070643', '0x800f0922'))
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-003' -Category 'Storage/Servicing' `
                -Name 'WinRE / System Reserved Partition' -Status 'Pass' `
                -Summary "$($winre.Label) has $($winre.FreeMB) MB free (healthy).")
        }
    }

    # Check 4: Comprehensive Pending Reboot Detection (5 sources + pending.xml)
    $rebootReasons = @()
    if (& $p.TestRegistryPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') {
        $rebootReasons += 'CBS\RebootPending'
    }
    if (& $p.TestRegistryPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending') {
        $rebootReasons += 'CBS\PackagesPending'
    }
    if (& $p.TestRegistryPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired') {
        $rebootReasons += 'WindowsUpdate\RebootRequired'
    }
    $sm = & $p.GetRegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    if ($sm -and $sm.ContainsKey('PendingFileRenameOperations') -and $null -ne $sm['PendingFileRenameOperations'] -and @($sm['PendingFileRenameOperations']).Count -gt 0) {
        $rebootReasons += 'PendingFileRenameOperations'
    }
    $activeCn = & $p.GetRegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName'
    $pendingCn = & $p.GetRegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName'
    if ($activeCn -and $pendingCn -and $activeCn.ContainsKey('ComputerName') -and $pendingCn.ContainsKey('ComputerName')) {
        if ([string]$activeCn['ComputerName'] -ne [string]$pendingCn['ComputerName']) {
            $rebootReasons += 'PendingComputerRename'
        }
    }
    if (& $p.TestFilePath 'C:\Windows\WinSxS\pending.xml') {
        $rebootReasons += 'WinSxS\pending.xml'
    }

    $pendingReboot = ($rebootReasons.Count -gt 0)
    if ($pendingReboot) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-004' -Category 'Storage/Servicing' `
            -Name 'Pending Reboot Detection' -Status 'Warning' `
            -Summary "Pending reboot detected via: $($rebootReasons -join ', ')." `
            -Details 'A pending reboot frequently blocks cumulative updates with 0x80070bc9 or 0x80242014.' `
            -Evidence @{ Reasons = $rebootReasons } -ErrorCodes @('0x80070bc9', '0x80242014'))
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-004' -Category 'Storage/Servicing' `
            -Name 'Pending Reboot Detection' -Status 'Pass' -Summary 'No pending reboot flags detected.')
    }

    # Check 5: DISM Component Store Health (CheckHealth default / ScanHealth in -Deep)
    $dismCorrupt = $false
    $dismStatusText = ''
    if (-not $Context.IsElevated) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-005' -Category 'Storage/Servicing' `
            -Name 'DISM Component Store Health' -Status 'Skipped' `
            -Summary 'Skipped (requires Administrator elevation to run DISM).')
    } else {
        $dismArg = if ($Context.Options.Deep) { '/Online /Cleanup-Image /ScanHealth' } else { '/Online /Cleanup-Image /CheckHealth' }
        $dismTimeout = if ($Context.Options.Deep) { 600 } else { 30 }
        $dismRes = & $p.InvokeProcess -FilePath 'dism.exe' -Arguments $dismArg -TimeoutSeconds $dismTimeout
        $out = [string]$dismRes.StdOut
        $dismStatusText = $out
        if ($dismRes.TimedOut) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-005' -Category 'Storage/Servicing' `
                -Name 'DISM Component Store Health' -Status 'Warning' `
                -Summary "DISM ($dismArg) timed out after ${dismTimeout}s.")
        } elseif ($dismRes.ExitCode -eq 0 -and $out -match '(?i)no component store corruption detected') {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-005' -Category 'Storage/Servicing' `
                -Name 'DISM Component Store Health' -Status 'Pass' `
                -Summary "DISM ($dismArg) reported no component store corruption.")
        } elseif ($out -match '(?i)component store is repairable|corruption was detected|component store is corrupt') {
            $dismCorrupt = $true
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-005' -Category 'Storage/Servicing' `
                -Name 'DISM Component Store Health' -Status 'Critical' `
                -Summary "Component store corruption detected by DISM ($dismArg)." `
                -ErrorCodes @('0x80073712', '0x800f0831') -RemediationIds @('REM-DISM-RESTORE', 'REM-SFC-SCAN'))
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-005' -Category 'Storage/Servicing' `
                -Name 'DISM Component Store Health' -Status 'Warning' `
                -Summary "DISM ($dismArg) exited with code $($dismRes.ExitCode).")
        }
    }

    # Check 6: Patch Freshness / Recent HotFixes
    $hotfixes = @(Get-WUTHotFixesCached -Context $Context)
    $maxDays = if ($Context.Baseline) { [int]$Context.Baseline.MaxDaysSinceLastUpdate } else { 90 }
    $latestDate = $null
    $latestKb = ''
    foreach ($hf in $hotfixes) {
        if ($hf.InstalledOn) {
            try {
                $dt = [datetime]$hf.InstalledOn
                if ($null -eq $latestDate -or $dt -gt $latestDate) {
                    $latestDate = $dt
                    $latestKb = [string]$hf.HotFixID
                }
            } catch {}
        }
    }
    $daysSincePatch = if ($null -ne $latestDate) { [math]::Round(((Get-Date) - $latestDate).TotalDays, 0) } else { -1 }
    if ($daysSincePatch -gt $maxDays) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-006' -Category 'Storage/Servicing' `
            -Name 'Patch Freshness' -Status 'Warning' `
            -Summary "No updates installed in $daysSincePatch days (threshold: $maxDays days; last: $latestKb on $($latestDate.ToString('yyyy-MM-dd')))." `
            -Evidence @{ DaysSinceLastPatch = $daysSincePatch; LatestKB = $latestKb; ThresholdDays = $maxDays })
    } elseif ($daysSincePatch -ge 0) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-006' -Category 'Storage/Servicing' `
            -Name 'Patch Freshness' -Status 'Pass' `
            -Summary "Last update installed $daysSincePatch day(s) ago ($latestKb on $($latestDate.ToString('yyyy-MM-dd'))).")
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'STR-006' -Category 'Storage/Servicing' `
            -Name 'Patch Freshness' -Status 'Info' -Summary 'Unable to determine last hotfix install date.')
    }

    $Context.StorageState = [PSCustomObject]@{
        SystemDriveFreeGB     = $sysFreeGB
        SystemDriveFreePct    = $sysFreePct
        SoftwareDistGB        = $sdGB
        DataStoreExists       = $dataStoreExists
        DatastoreReparsePoint = $dsReparse
        DatastoreInfo         = $dsInfo
        WinREInfo             = $winre
        WinRELow              = $winreLow
        PendingReboot         = $pendingReboot
        PendingRebootReasons  = $rebootReasons
        DismCorrupt           = $dismCorrupt
        DismOutput            = $dismStatusText
        DaysSinceLastPatch    = $daysSincePatch
        LatestKB              = $latestKb
    }
}
