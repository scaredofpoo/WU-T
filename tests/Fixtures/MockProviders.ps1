# WU-T Synthetic Windows Server Fixtures (9 realistic scenarios for deterministic automated testing)

function New-WUTMockWinHttpBytes {
    param(
        [int]$Flags = 0x01,
        [string]$ProxyServer = '',
        [string]$BypassList = '',
        [string]$AutoConfig = ''
    )

    $ms = New-Object System.IO.MemoryStream
    $bw = New-Object System.IO.BinaryWriter($ms)
    $bw.Write([uint32]0x28)
    $bw.Write([uint32]1)
    $bw.Write([uint32]$Flags)

    [byte[]]$pBytes = if ($ProxyServer) { [System.Text.Encoding]::ASCII.GetBytes($ProxyServer) } else { New-Object byte[] 0 }
    $bw.Write([uint32]$pBytes.Length)
    if ($pBytes.Length -gt 0) { $bw.Write($pBytes, 0, $pBytes.Length) }

    [byte[]]$bBytes = if ($BypassList) { [System.Text.Encoding]::ASCII.GetBytes($BypassList) } else { New-Object byte[] 0 }
    $bw.Write([uint32]$bBytes.Length)
    if ($bBytes.Length -gt 0) { $bw.Write($bBytes, 0, $bBytes.Length) }

    [byte[]]$aBytes = if ($AutoConfig) { [System.Text.Encoding]::ASCII.GetBytes($AutoConfig) } else { New-Object byte[] 0 }
    $bw.Write([uint32]$aBytes.Length)
    if ($aBytes.Length -gt 0) { $bw.Write($aBytes, 0, $aBytes.Length) }

    $bw.Flush()
    return ,$ms.ToArray()
}

function New-WUTMockScenarioProviders {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet(
            'HealthyMU2022',
            'HealthyWSUS2019',
            'Proxy407System',
            'SslMitmUntrusted',
            'MismatchRangeAB',
            'WsusDualScanBypass',
            'Legacy2012R2TlsSha2',
            'StorageServicingNightmare',
            'NonElevatedDrift'
        )]
        [string]$Scenario
    )

    $state = @{
        Hostname      = 'SRV-APP-01'
        Domain        = 'corp.fabrikam.local'
        IPs           = @('192.168.50.10')
        Elevated      = $true
        LanguageMode  = 'FullLanguage'
        Caption       = 'Microsoft Windows Server 2022 Standard'
        Version       = '10.0.20348'
        Build         = '20348'
        Is2012R2      = $false
        Is2016        = $false
        Registry      = @{}
        Services      = @{
            'wuauserv'         = [PSCustomObject]@{ Name = 'wuauserv'; DisplayName = 'Windows Update'; Status = 'Running'; StartType = 'Manual'; StartName = 'LocalSystem'; PathName = 'C:\Windows\system32\svchost.exe'; Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'; Win32ExitCode = 0; ServiceSpecificExitCode = 0 }
            'bits'             = [PSCustomObject]@{ Name = 'bits'; DisplayName = 'BITS'; Status = 'Running'; StartType = 'Automatic'; StartName = 'LocalSystem'; PathName = 'C:\Windows\system32\svchost.exe'; Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)'; Win32ExitCode = 0; ServiceSpecificExitCode = 0 }
            'cryptsvc'         = [PSCustomObject]@{ Name = 'cryptsvc'; DisplayName = 'Cryptographic Services'; Status = 'Running'; StartType = 'Automatic'; StartName = 'NT Authority\NetworkService'; PathName = 'C:\Windows\system32\svchost.exe'; Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'; Win32ExitCode = 0; ServiceSpecificExitCode = 0 }
            'trustedinstaller' = [PSCustomObject]@{ Name = 'trustedinstaller'; DisplayName = 'Windows Modules Installer'; Status = 'Stopped'; StartType = 'Manual'; StartName = 'LocalSystem'; PathName = 'C:\Windows\servicing\TrustedInstaller.exe'; Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'; Win32ExitCode = 0; ServiceSpecificExitCode = 0 }
            'msiserver'        = [PSCustomObject]@{ Name = 'msiserver'; DisplayName = 'Windows Installer'; Status = 'Stopped'; StartType = 'Manual'; StartName = 'LocalSystem'; PathName = 'C:\Windows\system32\msiexec.exe'; Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'; Win32ExitCode = 0; ServiceSpecificExitCode = 0 }
            'w32time'          = [PSCustomObject]@{ Name = 'w32time'; DisplayName = 'Windows Time'; Status = 'Running'; StartType = 'Automatic'; StartName = 'NT Authority\LocalService'; PathName = 'C:\Windows\system32\svchost.exe'; Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'; Win32ExitCode = 0; ServiceSpecificExitCode = 0 }
            'usosvc'           = [PSCustomObject]@{ Name = 'usosvc'; DisplayName = 'Update Orchestrator'; Status = 'Running'; StartType = 'Automatic'; StartName = 'LocalSystem'; PathName = 'C:\Windows\system32\svchost.exe'; Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'; Win32ExitCode = 0; ServiceSpecificExitCode = 0 }
            'dosvc'            = [PSCustomObject]@{ Name = 'dosvc'; DisplayName = 'Delivery Optimization'; Status = 'Running'; StartType = 'Manual'; StartName = 'NT Authority\NetworkService'; PathName = 'C:\Windows\system32\svchost.exe'; Sddl = 'D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)'; Win32ExitCode = 0; ServiceSpecificExitCode = 0 }
        }
        WinHttp       = [PSCustomObject]@{ NetshOutput = 'Direct access (no proxy server).'; NetshExit = 0; Parsed = $true; AccessType = 'DIRECT'; ProxyServer = ''; BypassList = ''; AutoConfig = ''; AutoDetect = $false }
        DiskFreeGB    = 80.5
        DiskFreePct   = 62.0
        SoftDistBytes = [int64](800MB)
        WinRE         = [PSCustomObject]@{ Label = 'Recovery'; SizeMB = 600; FreeMB = 340; DriveLetter = '' }
        PendingRebootPaths = @()
        DismOut       = 'No component store corruption detected.'
        DismExit      = 0
        ClockOffset   = 0.25
        HotFixes      = @([PSCustomObject]@{ HotFixID = 'KB5048655'; Description = 'Security Update'; InstalledOn = (Get-Date).AddDays(-10) })
        BitsJobs      = @()
        Events        = @{}
        Files         = @{
            'C:\Windows\SoftwareDistribution'                         = $true
            'C:\Windows\SoftwareDistribution\DataStore\DataStore.edb' = $true
            'C:\Windows\System32\catroot2'                            = $true
            'C:\ProgramData\Microsoft\Network\Downloader\qmgr.db'     = $true
        }
        FileTails     = @{}
        ActiveServicingProcesses = @()
        DatastoreInfo = [PSCustomObject]@{
            DataStorePath  = 'C:\Windows\SoftwareDistribution\DataStore'
            Exists         = $true
            IsReparsePoint = $false
            EdbExists      = $true
            EdbSizeMB      = 128.4
            EdbLastWrite   = (Get-Date).AddHours(-2).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
            EseLogCount    = 3
            LatestEseLog   = 'edb.log'
        }
        Mutations     = New-Object System.Collections.Generic.List[string]
        ProbeOverride = $null
        SystemProbeOverride = $null
        DnsOverride   = $null
        WuaHistoryOverride = $null
        WuaSearchOverride = $null
        WuaOfflineOverride = $null
    }

    switch ($Scenario) {
        'HealthyMU2022' {
            # Default clean Server 2022 Direct-to-MU
        }
        'HealthyWSUS2019' {
            $state.Hostname = 'SRV-WSUS-CLIENT'
            $state.Caption = 'Microsoft Windows Server 2019 Standard'
            $state.Version = '10.0.17763'
            $state.Build = '17763'
            $state.Registry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'] = @{ WUServer = 'http://wsus01.corp.fabrikam.local:8530'; WUStatusServer = 'http://wsus01.corp.fabrikam.local:8530'; DoNotConnectToWindowsUpdateInternetLocations = 1 }
            $state.Registry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'] = @{ UseWUServer = 1 }
            $state.Registry['HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'] = @{ SusClientId = '11111111-2222-3333-4444-555555555555' }
            $state.WinHttp = [PSCustomObject]@{ NetshOutput = 'Proxy Server(s): proxy.corp.fabrikam.local:8080'; NetshExit = 0; Parsed = $true; AccessType = 'PROXY'; ProxyServer = 'http://proxy.corp.fabrikam.local:8080'; BypassList = '<local>;wsus01.corp.fabrikam.local'; AutoConfig = ''; AutoDetect = $false }
            $state.Registry['HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'] = @{ ProxyEnable = 1; ProxyServer = 'http://proxy.corp.fabrikam.local:8080' }
            $state.Registry['Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Internet Settings'] = @{ ProxyEnable = 1; ProxyServer = 'http://proxy.corp.fabrikam.local:8080' }
        }
        'Proxy407System' {
            $state.Hostname = 'SRV-PROXY407'
            $state.WinHttp = [PSCustomObject]@{ NetshOutput = 'Proxy Server(s): http://svcuser:SuperSecretPass@proxy407.corp.fabrikam.local:8080'; NetshExit = 0; Parsed = $true; AccessType = 'PROXY'; ProxyServer = 'http://svcuser:SuperSecretPass@proxy407.corp.fabrikam.local:8080'; BypassList = '<local>'; AutoConfig = ''; AutoDetect = $false }
            $state.Registry['HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'] = @{ ProxyEnable = 1; ProxyServer = 'http://proxy407.corp.fabrikam.local:8080' }
            $state.Registry['Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Internet Settings'] = @{ ProxyEnable = 1; ProxyServer = 'http://proxy407.corp.fabrikam.local:8080' }
            $state.Events['Microsoft-Windows-WindowsUpdateClient/Operational'] = @(
                [PSCustomObject]@{ TimeCreated = (Get-Date).AddHours(-2).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 25; Level = 'Error'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Message = 'Windows Update failed to check for updates with error 0x8024401b.' }
            )
            $state.SystemProbeOverride = {
                param($Endpoints)
                return @($Endpoints | ForEach-Object {
                    [PSCustomObject]@{ Endpoint = $_.Name; Url = $_.Url; Purpose = $_.Purpose; HttpStatus = 407; ProxyAuthRequired = $true; Status = 'Critical'; LatencyMs = 45; ErrorDetail = 'The remote server returned an error: (407) Proxy Authentication Required.'; Identity = 'NT AUTHORITY\SYSTEM' }
                })
            }
            $state.ProbeOverride = {
                param($Profile, $EndpointName, $Url, $Purpose, $ProxyUrl, $CheckRange)
                if ($Profile -eq 'Current') {
                    return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'http://<redacted>@proxy407.corp.fabrikam.local:8080' -DnsResolved $true -TcpConnected $true -HttpStatus 407 -ProxyAuthRequired $true -ProxyAuthSchemes @('Negotiate', 'NTLM') -LatencyMs 30 -Status 'Critical' -ErrorDetail 'HTTP 407 Proxy Authentication Required')
                }
                return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'DIRECT' -DnsResolved $true -TcpConnected $true -HttpStatus $(if ($CheckRange) { 206 } else { 200 }) -RangeSupported $(if ($CheckRange) { $true } else { $null }) -TlsProtocol 'Tls12' -CertIssuer 'CN=Microsoft Azure TLS Issuing CA 01' -CertValid $true -LatencyMs 55 -Status 'Pass')
            }
        }
        'SslMitmUntrusted' {
            $state.Hostname = 'SRV-MITM-01'
            $state.Events['Microsoft-Windows-WindowsUpdateClient/Operational'] = @(
                [PSCustomObject]@{ TimeCreated = (Get-Date).AddHours(-1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 25; Level = 'Error'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Message = 'Failed with 0x80072f0d and 0x8024402f connecting to fe2.update.microsoft.com.' }
            )
            $state.ProbeOverride = {
                param($Profile, $EndpointName, $Url, $Purpose, $ProxyUrl, $CheckRange)
                if ($Url -like 'https://*') {
                    return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'http://zscaler.corp.fabrikam.local:8080' -DnsResolved $true -TcpConnected $true -HttpStatus 0 -TlsProtocol 'Tls12' -CertIssuer 'CN=Zscaler Intermediate Root CA (corp)' -CertValid $false -SslInspectionDetected $true -SslInspectionVendor 'Zscaler' -RootCaTrusted $false -LatencyMs 42 -Status 'Critical' -ErrorDetail 'RemoteCertificateChainErrors')
                }
                return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'http://zscaler.corp.fabrikam.local:8080' -DnsResolved $true -TcpConnected $true -HttpStatus $(if ($CheckRange) { 206 } else { 200 }) -RangeSupported $(if ($CheckRange) { $true } else { $null }) -LatencyMs 30 -Status 'Pass')
            }
        }
        'MismatchRangeAB' {
            $state.Hostname = 'SRV-RANGE-AB'
            $state.WinHttp = [PSCustomObject]@{ NetshOutput = 'Direct access (no proxy server).'; NetshExit = 0; Parsed = $true; AccessType = 'DIRECT'; ProxyServer = ''; BypassList = ''; AutoConfig = ''; AutoDetect = $false }
            $state.Registry['HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'] = @{ ProxyEnable = 1; ProxyServer = 'http://good-proxy.corp.fabrikam.local:8080' }
            $state.Registry['Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Internet Settings'] = @{ ProxyEnable = 0; ProxyServer = '' }
            $state.Events['Microsoft-Windows-WindowsUpdateClient/Operational'] = @(
                [PSCustomObject]@{ TimeCreated = (Get-Date).AddHours(-3).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 31; Level = 'Error'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Message = 'Download failed with 0x80200013 (range not supported).' }
            )
            $state.ProbeOverride = {
                param($Profile, $EndpointName, $Url, $Purpose, $ProxyUrl, $CheckRange)
                if ($Profile -eq 'Current' -and $CheckRange) {
                    return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'DIRECT' -DnsResolved $true -TcpConnected $true -HttpStatus 200 -RangeSupported $false -LatencyMs 40 -Status 'Fail' -ErrorDetail 'Proxy stripped Range header (HTTP 200 instead of 206).')
                }
                if ($Profile -eq 'TestProxy') {
                    return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'http://good-proxy.corp.fabrikam.local:8080' -DnsResolved $true -TcpConnected $true -HttpStatus $(if ($CheckRange) { 206 } else { 200 }) -RangeSupported $(if ($CheckRange) { $true } else { $null }) -TlsProtocol 'Tls12' -CertIssuer 'CN=Microsoft TLS RSA CA' -CertValid $true -LatencyMs 35 -Status 'Pass')
                }
                return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed 'DIRECT' -DnsResolved $true -TcpConnected $true -HttpStatus 200 -TlsProtocol 'Tls12' -CertIssuer 'CN=Microsoft TLS RSA CA' -CertValid $true -LatencyMs 35 -Status 'Pass')
            }
        }
        'WsusDualScanBypass' {
            $state.Hostname = 'SRV-WSUS-BAD'
            $state.Registry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate'] = @{ WUServer = 'http://wsus-bad.corp.fabrikam.local:8530'; WUStatusServer = 'http://wsus-bad.corp.fabrikam.local:8530'; DeferQualityUpdates = 1; DisableDualScan = 0 }
            $state.Registry['HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU'] = @{ UseWUServer = 1 }
            $state.WinHttp = [PSCustomObject]@{ NetshOutput = 'Proxy Server(s): proxy.corp.fabrikam.local:8080'; NetshExit = 0; Parsed = $true; AccessType = 'PROXY'; ProxyServer = 'http://proxy.corp.fabrikam.local:8080'; BypassList = '<local>'; AutoConfig = ''; AutoDetect = $false }
            $state.Registry['HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings'] = @{ ProxyEnable = 1; ProxyServer = 'http://proxy.corp.fabrikam.local:8080' }
            $state.Registry['Registry::HKEY_USERS\.DEFAULT\Software\Microsoft\Windows\CurrentVersion\Internet Settings'] = @{ ProxyEnable = 1; ProxyServer = 'http://proxy.corp.fabrikam.local:8080' }
            $state.Events['Microsoft-Windows-WindowsUpdateClient/Operational'] = @(
                [PSCustomObject]@{ TimeCreated = (Get-Date).AddHours(-1).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); LogName = 'Microsoft-Windows-WindowsUpdateClient/Operational'; Id = 25; Level = 'Error'; ProviderName = 'Microsoft-Windows-WindowsUpdateClient'; Message = 'WSUS returned HTTP 500 error 0x8024401f.' }
            )
            $state.ProbeOverride = {
                param($Profile, $EndpointName, $Url, $Purpose, $ProxyUrl, $CheckRange)
                if ($EndpointName -like 'WSUS*') {
                    return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed $ProxyUrl -DnsResolved $true -TcpConnected $true -HttpStatus 500 -LatencyMs 80 -Status 'Fail' -ErrorDetail 'HTTP 500 Internal Server Error')
                }
                return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose -ProxyUsed $ProxyUrl -DnsResolved $true -TcpConnected $true -HttpStatus $(if ($CheckRange) { 206 } else { 200 }) -RangeSupported $(if ($CheckRange) { $true } else { $null }) -TlsProtocol 'Tls12' -CertIssuer 'CN=Microsoft TLS RSA CA' -CertValid $true -LatencyMs 25 -Status 'Pass')
            }
        }
        'Legacy2012R2TlsSha2' {
            $state.Hostname = 'SRV-2012R2-OLD'
            $state.Caption = 'Microsoft Windows Server 2012 R2 Standard'
            $state.Version = '6.3.9600'
            $state.Build = '9600'
            $state.Is2012R2 = $true
            $state.HotFixes = @([PSCustomObject]@{ HotFixID = 'KB2919355'; Description = 'Update'; InstalledOn = (Get-Date).AddDays(-400) })
            $state.Registry['HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'] = @{ DefaultSecureProtocols = 0x00000080 }
            $state.Registry['HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Internet Settings\WinHttp'] = @{ DefaultSecureProtocols = 0x00000080 }
            $state.Registry['HKLM:\SOFTWARE\Microsoft\.NETFramework\v4.0.30319'] = @{ SchUseStrongCrypto = 0 }
            $state.FileTails['C:\Windows\WindowsUpdate.log'] = @(
                '2026-12-20 10:00:00 FATAL: WinHttpSendRequest failed 0x80072f7d',
                '2026-12-20 10:01:00 ERROR: Signature check failed 0x800b0100'
            )
            $state.Files['C:\ProgramData\Microsoft\Network\Downloader\qmgr0.dat'] = $true
            $state.ClockOffset = 420.5
        }
        'StorageServicingNightmare' {
            $state.Hostname = 'SRV-BROKEN-09'
            $state.DiskFreeGB = 1.2
            $state.DiskFreePct = 1.5
            $state.SoftDistBytes = [int64](6.5GB)
            $state.WinRE = [PSCustomObject]@{ Label = 'Recovery'; SizeMB = 500; FreeMB = 42; DriveLetter = '' }
            $state.PendingRebootPaths = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending')
            $state.DismOut = 'The component store is repairable.'
            $state.DismExit = 0
            $state.Services['wuauserv'].StartType = 'Disabled'
            $state.Services['wuauserv'].Status = 'Stopped'
            $state.BitsJobs = @(
                [PSCustomObject]@{ JobId = 'j1'; DisplayName = 'WU Client Download'; JobState = 'Error'; ErrorContext = 'RemoteFile'; ErrorCode = '0x80200010'; ErrorDesc = 'Connection closed 0x80200010'; RemoteUrls = @('http://dl.delivery.mp.microsoft.com/file.cab') }
            )
            $state.FileTails['C:\Windows\Logs\CBS\CBS.log'] = @(
                '2026-12-27 01:00:00, Error CBS Failed to resolve package 0x800f081f [HRESULT = 0x800f081f]',
                '2026-12-27 01:02:00, Error CBS Installer failed 0x80070643'
            )
            $state.FileTails['C:\Windows\SoftwareDistribution\ReportingEvents.log'] = @(
                "{GUID}`t2026-12-27 01:05:00:000`t1`t182`tFailure`tContent Install`tInstallation Failure: 0x80070643"
            )
        }
        'NonElevatedDrift' {
            $state.Hostname = 'SRV-DRIFT-01'
            $state.Elevated = $false
            $state.WinHttp = [PSCustomObject]@{ NetshOutput = 'Direct access (no proxy server).'; NetshExit = 0; Parsed = $true; AccessType = 'DIRECT'; ProxyServer = ''; BypassList = ''; AutoConfig = ''; AutoDetect = $false }
        }
    }

    $rawProviders = @{
        _State = $state
        GetOSInfo = {
            return [PSCustomObject]@{
                Hostname         = $state.Hostname
                Domain           = $state.Domain
                Caption          = $state.Caption
                Version          = $state.Version
                BuildNumber      = $state.Build
                InstallationType = 'Server'
                LastBootUpTime   = (Get-Date).AddDays(-5)
                Architecture     = '64-bit'
                IsServer2012R2   = $state.Is2012R2
                IsServer2016     = $state.Is2016
                PSVersion        = [string]$PSVersionTable.PSVersion
            }
        }
        IsElevated      = { return [bool]$state.Elevated }
        GetLanguageMode = { return [string]$state.LanguageMode }
        GetRegistryValues = {
            param([string]$Path)
            if ($state.Registry.ContainsKey($Path)) { return $state.Registry[$Path] }
            return $null
        }
        GetRegistryBinary = { param([string]$Path, [string]$Name) return $null }
        TestRegistryPath  = {
            param([string]$Path)
            return ($state.PendingRebootPaths -contains $Path)
        }
        GetServiceInfo    = {
            param([string]$Name)
            if ($state.Services.ContainsKey($Name)) { return $state.Services[$Name] }
            return $null
        }
        GetDiskSpace      = {
            return @([PSCustomObject]@{ Drive = 'C:'; Label = 'OS'; SizeGB = 120; FreeGB = $state.DiskFreeGB; FreePct = $state.DiskFreePct })
        }
        GetWinREInfo      = { return $state.WinRE }
        GetHotFixes       = { return $state.HotFixes }
        GetTimeSyncInfo   = { return [PSCustomObject]@{ Available = $true; Source = 'dc01.corp.fabrikam.local'; OffsetSeconds = $state.ClockOffset; RawOutput = "Source: dc01`nPhase Offset: $($state.ClockOffset)s" } }
        InvokeProcess     = {
            param([string]$FilePath, [string]$Arguments = '', [int]$TimeoutSeconds = 30)
            $state.Mutations.Add("PROC:$FilePath $Arguments")
            if ($FilePath -like '*dism*') {
                return [PSCustomObject]@{ ExitCode = $state.DismExit; StdOut = $state.DismOut; StdErr = ''; TimedOut = $false }
            }
            if ($FilePath -like '*netsh*' -and $Arguments -match 'winhttp dump') {
                return [PSCustomObject]@{ ExitCode = 0; StdOut = "# WinHTTP dump`r`npushd winhttp`r`nset proxy proxy-server=`"$($state.WinHttp.ProxyServer)`" bypass-list=`"$($state.WinHttp.BypassList)`"`r`npopd"; StdErr = ''; TimedOut = $false }
            }
            if ($FilePath -like '*netsh*' -and $Arguments -match 'set proxy') {
                if ($Arguments -match 'bypass-list="([^"]+)"') {
                    $state.WinHttp.BypassList = $Matches[1]
                }
                if ($Arguments -match 'proxy-server="([^"]+)"') {
                    $state.WinHttp.ProxyServer = $Matches[1]
                    $state.WinHttp.AccessType = 'PROXY'
                }
            }
            return [PSCustomObject]@{ ExitCode = 0; StdOut = 'OK'; StdErr = ''; TimedOut = $false }
        }
        GetWinHttpProxy   = { return $state.WinHttp }
        GetBitsJobs       = { return $state.BitsJobs }
        GetActiveServicingProcesses = { return @($state.ActiveServicingProcesses) }
        GetDatastoreInfo  = { return $state.DatastoreInfo }
        GetEventLogEntries = {
            param([string]$LogName, [datetime]$StartTime, [int]$MaxEvents = 50, [int[]]$Ids = @())
            if ($state.Events.ContainsKey($LogName)) { return $state.Events[$LogName] }
            return @()
        }
        GetFileContentTail = {
            param([string]$Path, [int]$TailLines = 200)
            if ($state.FileTails.ContainsKey($Path)) { return $state.FileTails[$Path] }
            return @()
        }
        TestFilePath      = {
            param([string]$Path)
            if ($state.Files.ContainsKey($Path)) { return [bool]$state.Files[$Path] }
            return $false
        }
        GetDirectorySize  = { param([string]$Path) return [int64]$state.SoftDistBytes }
        ResolveDns        = {
            param([string]$HostName)
            if ($state.DnsOverride) { return (& $state.DnsOverride $HostName) }
            return @('10.1.2.3')
        }
        InvokeEndpointProbe = {
            param([string]$Profile, [string]$EndpointName, [string]$Url, [string]$Purpose, [string]$ProxyUrl = '', [bool]$CheckRange = $false, [int]$TimeoutSeconds = 12, [string]$ExpectedCorporateCA = '')
            if ($state.ProbeOverride) {
                return (& $state.ProbeOverride $Profile $EndpointName $Url $Purpose $ProxyUrl $CheckRange)
            }
            return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose `
                -ProxyUsed $(if ($ProxyUrl) { $ProxyUrl } else { 'DIRECT' }) -DnsResolved $true -ResolvedIPs @('20.50.1.1') `
                -TcpConnected $true -HttpStatus $(if ($CheckRange) { 206 } else { 200 }) `
                -RangeSupported $(if ($CheckRange) { $true } else { $null }) `
                -TlsProtocol $(if ($Url -like 'https://*') { 'Tls12' } else { '' }) `
                -CertIssuer $(if ($Url -like 'https://*') { 'CN=Microsoft Azure TLS Issuing CA 01' } else { '' }) `
                -CertValid $(if ($Url -like 'https://*') { $true } else { $null }) `
                -LatencyMs 22 -Status 'Pass')
        }
        GetWuaHistory     = {
            param([int]$TimeoutSeconds = 90)
            if ($state.WuaHistoryOverride) { return (& $state.WuaHistoryOverride $TimeoutSeconds) }
            return [PSCustomObject]@{ Available = $true; TimedOut = $false; LastStage = 'Done'; LastSearchSuccessDate = (Get-Date).AddHours(-6).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); LastInstallSuccessDate = (Get-Date).AddDays(-10).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); History = @() }
        }
        InvokeWuaSearch   = {
            param([int]$TimeoutSeconds = 90)
            if ($state.WuaSearchOverride) { return (& $state.WuaSearchOverride $TimeoutSeconds) }
            return [PSCustomObject]@{ Success = $true; TimedOut = $false; LastStage = 'Done'; UpdateCount = 2; ResultCode = 2; Error = '' }
        }
        InvokeWuaOfflineSearch = {
            param([int]$TimeoutSeconds = 90)
            if ($state.WuaOfflineOverride) { return (& $state.WuaOfflineOverride $TimeoutSeconds) }
            return [PSCustomObject]@{ Success = $true; TimedOut = $false; LastStage = 'Done'; UpdateCount = 1; ResultCode = 2; Entries = @([PSCustomObject]@{ Title = '2026-12 Cumulative Update'; IsDownloaded = $true; RebootRequired = $false }); Error = '' }
        }
        InvokeSystemProbe = {
            param([array]$Endpoints, [string]$ProxyServer, [string]$BypassList, [int]$TimeoutSeconds = 60)
            if ($state.SystemProbeOverride) { return (& $state.SystemProbeOverride $Endpoints) }
            return @($Endpoints | ForEach-Object {
                [PSCustomObject]@{ Endpoint = $_.Name; Url = $_.Url; Purpose = $_.Purpose; HttpStatus = 200; ProxyAuthRequired = $false; Status = 'Pass'; LatencyMs = 30; ErrorDetail = ''; Identity = 'NT AUTHORITY\SYSTEM' }
            })
        }
        GetSystemIPs      = { return $state.IPs }
        GetTrustedRootCAs = { return @() }
        CopyOrBackupItem  = { param($s, $d) $state.Mutations.Add("BACKUP:$s->$d") }
        SetRegistryValue  = {
            param($Path, $Name, $Value, $Type)
            $state.Mutations.Add("REG:$Path\$Name=$Value")
            if (-not $state.Registry.ContainsKey($Path)) { $state.Registry[$Path] = @{} }
            $state.Registry[$Path][$Name] = $Value
        }
        RestartOrStartService = {
            param($Name, $StartupType)
            $state.Mutations.Add("SVC:$Name($StartupType)")
            if ($state.Services.ContainsKey($Name)) {
                if ($StartupType) { $state.Services[$Name].StartType = $StartupType }
                $state.Services[$Name].Status = 'Running'
            }
        }
        ClearBitsJobs     = {
            $n = @($state.BitsJobs | Where-Object { $_.JobState -in @('Error', 'TransientError') }).Count
            $state.Mutations.Add("BITS_CLEAR:$n")
            $state.BitsJobs = @()
            return $n
        }
        RenamePath        = { param($Path, $NewName) $state.Mutations.Add("RENAME:$Path->$NewName") }
    }
    $bound = @{}
    foreach ($k in $rawProviders.Keys) {
        if ($rawProviders[$k] -is [scriptblock]) {
            $bound[$k] = $rawProviders[$k].GetNewClosure()
        } else {
            $bound[$k] = $rawProviders[$k]
        }
    }
    return $bound
}
