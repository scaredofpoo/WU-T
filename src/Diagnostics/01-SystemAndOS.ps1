# WU-T Diagnostic Module 01: System, OS, Legacy TLS 1.2 / SHA-2, and Time Sync

function Invoke-WUTDiagSystemAndOS {
    param([Parameter(Mandatory = $true)][object]$Context)

    $p = $Context.Providers
    $os = $Context.OSInfo
    $sw = [System.Diagnostics.Stopwatch]::StartNew()

    $uptimeDays = 0
    try {
        if ($os.LastBootUpTime) {
            $uptimeDays = [math]::Round(((Get-Date) - ([datetime]$os.LastBootUpTime)).TotalDays, 1)
        }
    } catch {}

    $state = [PSCustomObject]@{
        OSCaption          = [string]$os.Caption
        OSVersion          = [string]$os.Version
        BuildNumber        = [string]$os.BuildNumber
        InstallationType   = [string]$os.InstallationType
        IsServerCore       = ($os.InstallationType -match '(?i)Core')
        IsServer2012R2     = [bool]$os.IsServer2012R2
        IsServer2016       = [bool]$os.IsServer2016
        UptimeDays         = $uptimeDays
        IsElevated         = [bool]$Context.IsElevated
        LanguageMode       = [string]$Context.LanguageMode
        Tls12SchannelOk    = $true
        Tls12WinHttp64Ok   = $true
        Tls12WinHttp32Ok   = $true
        DotNetStrongCrypto = $true
        Sha2Kb4474419      = $true
        Sha2Kb4490628      = $true
        ClockSkewSeconds   = 0
        TimeSource         = ''
    }

    # Check 1: OS & Runtime Profile
    $runtimeStatus = if ($Context.LanguageMode -ne 'FullLanguage') { 'Warning' } else { 'Info' }
    $runtimeSummary = "$($os.Caption) (Build $($os.BuildNumber), $($os.InstallationType)), PS $($os.PSVersion), Uptime ${uptimeDays}d"
    if ($Context.LanguageMode -ne 'FullLanguage') {
        $runtimeSummary += " | LanguageMode=$($Context.LanguageMode) (some .NET/COM checks may degrade)"
    }
    Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-001' -Category 'System' `
        -Name 'OS & PowerShell Runtime' -Status $runtimeStatus -Summary $runtimeSummary `
        -Evidence @{
            Caption          = $state.OSCaption
            Version          = $state.OSVersion
            BuildNumber      = $state.BuildNumber
            InstallationType = $state.InstallationType
            UptimeDays       = $uptimeDays
            PSVersion        = [string]$os.PSVersion
            LanguageMode     = $state.LanguageMode
            IsElevated       = $state.IsElevated
        } -DurationMs ([int]$sw.ElapsedMilliseconds))

    # Check 2: Elevation status
    if ($Context.IsElevated) {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-002' -Category 'System' `
            -Name 'Administrator Elevation' -Status 'Pass' -Summary 'Running with Administrator elevation; full diagnostics available.')
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-002' -Category 'System' `
            -Name 'Administrator Elevation' -Status 'Warning' `
            -Summary 'Running non-elevated. Admin-only checks (HKU\.DEFAULT, DISM, remediation, SYSTEM probe) will be skipped.' `
            -Details 'Re-run from an elevated PowerShell prompt for full diagnostics and remediation.')
    }

    # Check 3: TLS 1.2 Schannel / WinHTTP / .NET (critical on Server 2012 R2 & 2016)
    if ($state.IsServer2012R2 -or $state.IsServer2016) {
        $schannelTls12 = & $p.GetRegistryValues 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\SCHANNEL\Protocols\TLS 1.2\Client'
        $winhttp64 = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'
        $winhttp32 = & $p.GetRegistryValues 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'
        $dotnet64 = & $p.GetRegistryValues 'HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319'
        $dotnet32 = & $p.GetRegistryValues 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\.NETFramework\v4.0.30319'

        $issues = @()

        # Schannel TLS 1.2 Client
        if ($null -ne $schannelTls12) {
            if ($schannelTls12.ContainsKey('Enabled') -and [int]$schannelTls12['Enabled'] -eq 0) {
                $state.Tls12SchannelOk = $false
                $issues += 'Schannel TLS 1.2 Client explicitly disabled (Enabled=0).'
            }
            if ($schannelTls12.ContainsKey('DisabledByDefault') -and [int]$schannelTls12['DisabledByDefault'] -eq 1) {
                $state.Tls12SchannelOk = $false
                $issues += 'Schannel TLS 1.2 Client has DisabledByDefault=1.'
            }
        } elseif ($state.IsServer2012R2) {
            $state.Tls12SchannelOk = $false
            $issues += 'Schannel TLS 1.2 Client key not explicitly enabled (recommended on Server 2012 R2).'
        }

        # WinHTTP DefaultSecureProtocols bit 0x00000800 = TLS 1.2
        $val64 = if ($winhttp64 -and $winhttp64.ContainsKey('DefaultSecureProtocols')) { [int]$winhttp64['DefaultSecureProtocols'] } else { 0 }
        $val32 = if ($winhttp32 -and $winhttp32.ContainsKey('DefaultSecureProtocols')) { [int]$winhttp32['DefaultSecureProtocols'] } else { 0 }
        if (($val64 -band 0x00000800) -eq 0) {
            $state.Tls12WinHttp64Ok = $false
            $issues += ('WinHTTP 64-bit DefaultSecureProtocols missing TLS 1.2 bit 0x800 (current=0x{0:x}).' -f $val64)
        }
        if (($val32 -band 0x00000800) -eq 0) {
            $state.Tls12WinHttp32Ok = $false
            $issues += ('WinHTTP WOW6432 DefaultSecureProtocols missing TLS 1.2 bit 0x800 (current=0x{0:x}).' -f $val32)
        }

        # .NET SchUseStrongCrypto
        $d64 = if ($dotnet64 -and $dotnet64.ContainsKey('SchUseStrongCrypto')) { [int]$dotnet64['SchUseStrongCrypto'] } else { 0 }
        $d32 = if ($dotnet32 -and $dotnet32.ContainsKey('SchUseStrongCrypto')) { [int]$dotnet32['SchUseStrongCrypto'] } else { 0 }
        if ($d64 -ne 1 -or $d32 -ne 1) {
            $state.DotNetStrongCrypto = $false
            $issues += ".NET Framework SchUseStrongCrypto not enabled (64-bit=$d64, 32-bit=$d32)."
        }

        if ($issues.Count -gt 0) {
            $tlsStatus = if (-not $state.Tls12WinHttp64Ok -or -not $state.Tls12SchannelOk) { 'Critical' } else { 'Warning' }
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-003' -Category 'System' `
                -Name 'Legacy TLS 1.2 Readiness (2012 R2 / 2016)' -Status $tlsStatus `
                -Summary ("TLS 1.2 hardening gaps detected: " + ($issues -join ' ')) `
                -Evidence @{
                    WinHttp64DefaultSecureProtocols = ('0x{0:x}' -f $val64)
                    WinHttp32DefaultSecureProtocols = ('0x{0:x}' -f $val32)
                    DotNet64StrongCrypto            = $d64
                    DotNet32StrongCrypto            = $d32
                    SchannelOk                      = $state.Tls12SchannelOk
                } -RemediationIds @('REM-TLS12-ENABLE'))
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-003' -Category 'System' `
                -Name 'Legacy TLS 1.2 Readiness (2012 R2 / 2016)' -Status 'Pass' `
                -Summary 'TLS 1.2 enabled across Schannel, WinHTTP (x64/x86), and .NET Framework.')
        }
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-003' -Category 'System' `
            -Name 'TLS 1.2 Readiness' -Status 'Pass' `
            -Summary 'Server 2019+ enables TLS 1.2 natively across Schannel and WinHTTP.')
    }

    # Check 4: Server 2012 R2 SHA-2 Code Signing prerequisites (KB4474419 / KB4490628)
    if ($state.IsServer2012R2) {
        $hotfixes = @(Get-WUTHotFixesCached -Context $Context)
        $ids = @($hotfixes | ForEach-Object { ([string]$_.HotFixID).ToUpperInvariant() })
        $state.Sha2Kb4474419 = ($ids -contains 'KB4474419')
        $state.Sha2Kb4490628 = ($ids -contains 'KB4490628')

        if (-not $state.Sha2Kb4474419 -or -not $state.Sha2Kb4490628) {
            $missing = @()
            if (-not $state.Sha2Kb4474419) { $missing += 'KB4474419' }
            if (-not $state.Sha2Kb4490628) { $missing += 'KB4490628' }
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-004' -Category 'System' `
                -Name 'Server 2012 R2 SHA-2 Signing Prerequisites' -Status 'Critical' `
                -Summary ("Missing required SHA-2 prerequisite update(s): " + ($missing -join ', ')) `
                -Details 'Modern Microsoft updates are exclusively SHA-2 signed. Without KB4474419 and KB4490628 (SSU), updates fail with 0x800b0100.' `
                -Evidence @{ MissingKBs = $missing; InstalledCount = $ids.Count } `
                -ErrorCodes @('0x800b0100'))
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-004' -Category 'System' `
                -Name 'Server 2012 R2 SHA-2 Signing Prerequisites' -Status 'Pass' `
                -Summary 'Both KB4474419 and KB4490628 are installed.')
        }
    }

    # Check 5: Time Sync / Clock Skew
    $timeInfo = & $p.GetTimeSyncInfo
    if ($null -ne $timeInfo -and $timeInfo.Available) {
        $state.ClockSkewSeconds = [double]$timeInfo.OffsetSeconds
        $state.TimeSource = [string]$timeInfo.Source
        if ($state.ClockSkewSeconds -gt 300) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-005' -Category 'System' `
                -Name 'System Clock & NTP Sync' -Status 'Critical' `
                -Summary ("Clock skew is $([math]::Round($state.ClockSkewSeconds, 1))s (>5 min limit); Source='$($state.TimeSource)'.") `
                -Details 'Clock skew breaks TLS certificate validity (0x80072f8f / 0x800b0101), Kerberos proxy auth, and WSUS auth tokens.' `
                -Evidence @{ OffsetSeconds = $state.ClockSkewSeconds; Source = $state.TimeSource } `
                -ErrorCodes @('0x80072f8f', '0x800b0101') `
                -RemediationIds @('REM-TIME-RESYNC'))
        } elseif ($state.ClockSkewSeconds -gt 60) {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-005' -Category 'System' `
                -Name 'System Clock & NTP Sync' -Status 'Warning' `
                -Summary ("Minor clock skew detected: $([math]::Round($state.ClockSkewSeconds, 1))s; Source='$($state.TimeSource)'.") `
                -Evidence @{ OffsetSeconds = $state.ClockSkewSeconds; Source = $state.TimeSource } `
                -RemediationIds @('REM-TIME-RESYNC'))
        } else {
            Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-005' -Category 'System' `
                -Name 'System Clock & NTP Sync' -Status 'Pass' `
                -Summary ("Clock synchronized within $([math]::Round($state.ClockSkewSeconds, 2))s (Source: $($state.TimeSource)).") `
                -Evidence @{ OffsetSeconds = $state.ClockSkewSeconds; Source = $state.TimeSource })
        }
    } else {
        Add-WUTCheckResult -Context $Context -Result (New-WUTCheckResult -CheckId 'SYS-005' -Category 'System' `
            -Name 'System Clock & NTP Sync' -Status 'Warning' `
            -Summary 'Unable to query w32tm status (Windows Time service may be stopped or unreachable).' `
            -RemediationIds @('REM-TIME-RESYNC'))
    }

    $sw.Stop()
    $Context.SystemState = $state
}
