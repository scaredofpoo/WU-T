# WU-T OS Provider Abstraction Layer (Zero Add-Type, PS 4.0/5.1/7+ compatible, fully mockable)

$script:WUTCustomProviders = $null

function Set-WUTProviders {
    param([Parameter(Mandatory = $true)][hashtable]$Providers)
    $script:WUTCustomProviders = $Providers
}

function Reset-WUTProviders {
    $script:WUTCustomProviders = $null
}

function Get-WUTProviders {
    if ($null -ne $script:WUTCustomProviders) {
        return $script:WUTCustomProviders
    }
    return (Get-WUTDefaultProviders)
}

function Test-WUTIsWindowsPlatform {
    if ($PSVersionTable.PSVersion.Major -lt 6) { return $true }
    return [bool]$IsWindows
}

function Parse-WUTWinHttpSettingsBinary {
    param([byte[]]$Bytes)

    $result = [PSCustomObject]@{
        Parsed      = $false
        Flags       = 0
        AccessType  = 'DIRECT'
        ProxyServer = ''
        BypassList  = ''
        AutoConfig  = ''
        AutoDetect  = $false
    }

    if ($null -eq $Bytes -or $Bytes.Length -lt 12) {
        return $result
    }

    try {
        # WINHTTP_CURRENT_USER_IE_PROXY_CONFIG / WinHttpSettings binary layout:
        # [0..3] DWORD version (typically 0x28 = 40)
        # [4..7] DWORD counter
        # [8..11] DWORD flags (0x01=DIRECT, 0x02=PROXY, 0x04=AUTO_PROXY_URL, 0x08=AUTO_DETECT)
        # [12..15] DWORD proxyLength, followed by ASCII bytes
        # [..] DWORD bypassLength, followed by ASCII bytes
        # [..] optional DWORD autoConfigLength, followed by ASCII bytes
        $flags = [BitConverter]::ToUInt32($Bytes, 8)
        $result.Flags = [int]$flags
        $result.AutoDetect = (($flags -band 0x08) -ne 0)

        $offset = 12
        if ($Bytes.Length -ge ($offset + 4)) {
            $proxyLen = [int][BitConverter]::ToUInt32($Bytes, $offset)
            $offset += 4
            if ($proxyLen -gt 0 -and ($offset + $proxyLen) -le $Bytes.Length) {
                $result.ProxyServer = [System.Text.Encoding]::ASCII.GetString($Bytes, $offset, $proxyLen).TrimEnd([char]0)
                $offset += $proxyLen
            }
        }
        if ($Bytes.Length -ge ($offset + 4)) {
            $bypassLen = [int][BitConverter]::ToUInt32($Bytes, $offset)
            $offset += 4
            if ($bypassLen -gt 0 -and ($offset + $bypassLen) -le $Bytes.Length) {
                $result.BypassList = [System.Text.Encoding]::ASCII.GetString($Bytes, $offset, $bypassLen).TrimEnd([char]0)
                $offset += $bypassLen
            }
        }
        if ($Bytes.Length -ge ($offset + 4)) {
            $pacLen = [int][BitConverter]::ToUInt32($Bytes, $offset)
            $offset += 4
            if ($pacLen -gt 0 -and ($offset + $pacLen) -le $Bytes.Length) {
                $result.AutoConfig = [System.Text.Encoding]::ASCII.GetString($Bytes, $offset, $pacLen).TrimEnd([char]0)
            }
        }

        if (($flags -band 0x02) -ne 0 -and -not [string]::IsNullOrEmpty($result.ProxyServer)) {
            $result.AccessType = 'PROXY'
        } elseif (($flags -band 0x04) -ne 0 -and -not [string]::IsNullOrEmpty($result.AutoConfig)) {
            $result.AccessType = 'PAC'
        } elseif (($flags -band 0x08) -ne 0) {
            $result.AccessType = 'WPAD'
        } else {
            $result.AccessType = 'DIRECT'
        }
        $result.Parsed = $true
    } catch {
        $result.Parsed = $false
    }

    return $result
}

function Resolve-WUTProxyForUrl {
    param(
        [string]$Url,
        [string]$ProxyServer,
        [string]$BypassList
    )

    if ([string]::IsNullOrEmpty($ProxyServer)) { return '' }

    $uri = $null
    try {
        $uri = New-Object System.Uri($Url)
    } catch {
        return ''
    }

    # Check bypass list (semicolon or space separated, supports <local>, wildcards, leading dot)
    if (-not [string]::IsNullOrEmpty($BypassList)) {
        $hostName = $uri.Host.ToLowerInvariant()
        $entries = $BypassList -split '[;,\s]+'
        foreach ($rawEntry in $entries) {
            $entry = $rawEntry.Trim().ToLowerInvariant()
            if ([string]::IsNullOrEmpty($entry)) { continue }
            if ($entry -eq '<local>' -and ($hostName -notmatch '\.')) { return '' }
            if ($entry -eq '*') { return '' }
            # Strip optional scheme/port for comparison
            $entryHost = $entry -replace '^https?://', ''
            $entryHost = $entryHost -replace ':\d+$', ''
            $wildcard = '^' + [regex]::Escape($entryHost).Replace('\*', '.*') + '$'
            if ($hostName -match $wildcard) { return '' }
            if ($entryHost.StartsWith('.') -and $hostName.EndsWith($entryHost)) { return '' }
        }
    }

    # Handle protocol-specific proxy string e.g. "http=p1:80;https=p2:443"
    $selected = $ProxyServer.Trim()
    if ($selected -match '=') {
        $map = @{}
        foreach ($part in ($selected -split ';')) {
            if ($part -match '^\s*([^=]+)=(.+)$') {
                $map[$Matches[1].Trim().ToLowerInvariant()] = $Matches[2].Trim()
            }
        }
        $scheme = $uri.Scheme.ToLowerInvariant()
        if ($map.ContainsKey($scheme)) {
            $selected = $map[$scheme]
        } elseif ($map.ContainsKey('https') -and $scheme -eq 'https') {
            $selected = $map['https']
        } elseif ($map.ContainsKey('http')) {
            $selected = $map['http']
        } else {
            return ''
        }
    }

    if ($selected -notmatch '^[a-zA-Z][a-zA-Z0-9+\-.]*://') {
        $selected = 'http://' + $selected
    }
    return $selected
}

function Test-WUTKnownSslInspectionIssuer {
    param(
        [string]$Issuer,
        [string]$ExpectedCorporateCA = ''
    )

    if ([string]::IsNullOrEmpty($Issuer)) {
        return [PSCustomObject]@{ IsInspection = $false; Vendor = '' }
    }

    $knownTrustedCAs = @(
        'Microsoft', 'DigiCert', 'Baltimore', 'GlobalSign', 'Entrust',
        'Sectigo', 'COMODO', 'GoDaddy', 'VeriSign', 'Symantec', 'GeoTrust', 'Thawte', 'USERTrust',
        'Certainly', 'Amazon', 'ISRG'
    )
    $vendorSignatures = @{
        'Zscaler'      = 'Zscaler'
        'Palo Alto'    = 'Palo Alto|PAN-OS'
        'BlueCoat'     = 'BlueCoat|Blue Coat|Symantec WSS'
        'Forcepoint'   = 'Forcepoint|Websense'
        'Netskope'     = 'Netskope'
        'Fortinet'     = 'Fortinet|FortiGate'
        'Sophos'       = 'Sophos'
        'Cisco Umbrella' = 'Cisco Umbrella|OpenDNS'
        'Squid'        = 'Squid'
        'Check Point'  = 'Check Point'
        'McAfee/Skyhigh' = 'McAfee|Skyhigh'
        'Barracuda'    = 'Barracuda'
    }

    foreach ($vendor in $vendorSignatures.Keys) {
        if ($Issuer -match $vendorSignatures[$vendor]) {
            return [PSCustomObject]@{ IsInspection = $true; Vendor = $vendor }
        }
    }

    if (-not [string]::IsNullOrEmpty($ExpectedCorporateCA) -and $Issuer -like "*$ExpectedCorporateCA*") {
        return [PSCustomObject]@{ IsInspection = $true; Vendor = "Corporate CA ($ExpectedCorporateCA)" }
    }

    foreach ($trusted in $knownTrustedCAs) {
        if ($Issuer -like "*$trusted*") {
            return [PSCustomObject]@{ IsInspection = $false; Vendor = '' }
        }
    }

    return [PSCustomObject]@{ IsInspection = $true; Vendor = 'Unknown / Internal Enterprise CA' }
}

function Read-WUTHttpHeaderBlock {
    param(
        [Parameter(Mandatory = $true)][System.IO.Stream]$Stream,
        [int]$MaxBytes = 16384
    )

    $ms = New-Object System.IO.MemoryStream
    $buf = New-Object byte[] 2048
    $headerText = ''
    try {
        while ($ms.Length -lt $MaxBytes) {
            $toRead = [Math]::Min($buf.Length, ($MaxBytes - [int]$ms.Length))
            $n = $Stream.Read($buf, 0, $toRead)
            if ($n -le 0) { break }
            $ms.Write($buf, 0, $n)
            $current = [System.Text.Encoding]::ASCII.GetString($ms.GetBuffer(), 0, [int]$ms.Length)
            $idx = $current.IndexOf("`r`n`r`n")
            if ($idx -ge 0) {
                $headerText = $current.Substring(0, $idx)
                break
            }
            $headerText = $current
        }
    } finally {
        $ms.Dispose()
    }
    return $headerText
}

function Invoke-WUTRawEndpointProbe {
    param(
        [string]$Profile,
        [string]$EndpointName,
        [string]$Url,
        [string]$Purpose,
        [string]$ProxyUrl = '',
        [bool]$CheckRange = $false,
        [int]$TimeoutSeconds = 12,
        [string]$ExpectedCorporateCA = ''
    )

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $proxyDisplay = if ([string]::IsNullOrEmpty($ProxyUrl)) { 'DIRECT' } else { Invoke-WUTSanitizeProxyUrl -Value $ProxyUrl }
    $uri = New-Object System.Uri($Url)
    $targetHost = $uri.Host
    $targetPort = $uri.Port
    $isHttps = ($uri.Scheme.ToLowerInvariant() -eq 'https')

    $dnsResolved = $false
    $resolvedIPs = @()
    $tcpConnected = $false
    $httpStatus = 0
    $httpStatusText = ''
    $rangeSupported = $null
    $tlsProtocol = ''
    $certSubject = ''
    $certIssuer = ''
    $certThumbprint = ''
    $certNotAfter = ''
    $certValid = $null
    $sslInspection = $false
    $sslVendor = ''
    $rootCaTrusted = $true
    $proxyAuthReq = $false
    $proxyAuthSchemes = @()
    $errorDetail = ''
    $rawHeaders = @{}
    $status = 'Pass'

    $connectHost = $targetHost
    $connectPort = $targetPort
    $proxyUri = $null
    $useProxy = $false
    if (-not [string]::IsNullOrEmpty($ProxyUrl)) {
        try {
            $proxyUri = New-Object System.Uri($ProxyUrl)
            $connectHost = $proxyUri.Host
            $connectPort = if ($proxyUri.Port -gt 0) { $proxyUri.Port } else { 8080 }
            $useProxy = $true
        } catch {
            return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose `
                -ProxyUsed $proxyDisplay -Status 'Critical' -ErrorDetail "Invalid proxy URI: $($_.Exception.Message)")
        }
    }

    # Step 1: DNS resolution (connect target: proxy host if proxied, else endpoint host)
    try {
        $addrs = [System.Net.Dns]::GetHostAddresses($connectHost)
        if ($addrs -and $addrs.Length -gt 0) {
            $dnsResolved = $true
            $resolvedIPs = @($addrs | ForEach-Object { $_.IPAddressToString })
        }
    } catch {
        $sw.Stop()
        return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose `
            -ProxyUsed $proxyDisplay -DnsResolved $false -LatencyMs ([int]$sw.ElapsedMilliseconds) `
            -Status 'Critical' -ErrorDetail "DNS resolution failed for ${connectHost}: $($_.Exception.Message)")
    }

    # Step 2: TCP connect + optional HTTP CONNECT + TLS inspection + HTTP HEAD/Range (pure .NET, zero Add-Type)
    $client = $null
    $stream = $null
    $sslStream = $null
    try {
        $client = New-Object System.Net.Sockets.TcpClient
        $timeoutMs = [Math]::Max(1000, $TimeoutSeconds * 1000)
        $async = $client.BeginConnect($connectHost, $connectPort, $null, $null)
        if (-not $async.AsyncWaitHandle.WaitOne($timeoutMs, $false)) {
            throw "TCP connect timed out after ${TimeoutSeconds}s to ${connectHost}:${connectPort}"
        }
        $client.EndConnect($async)
        $client.ReceiveTimeout = $timeoutMs
        $client.SendTimeout = $timeoutMs
        $tcpConnected = $true
        $stream = $client.GetStream()

        # If proxying HTTPS, send HTTP CONNECT tunnel request first
        if ($useProxy -and $isHttps) {
            $connectReq = "CONNECT ${targetHost}:${targetPort} HTTP/1.1`r`nHost: ${targetHost}:${targetPort}`r`nUser-Agent: WU-T/1.1`r`n`r`n"
            $connectBytes = [System.Text.Encoding]::ASCII.GetBytes($connectReq)
            $stream.Write($connectBytes, 0, $connectBytes.Length)
            $stream.Flush()

            $respText = Read-WUTHttpHeaderBlock -Stream $stream -MaxBytes 16384
            if ([string]::IsNullOrEmpty($respText)) {
                throw 'Proxy closed connection during HTTP CONNECT.'
            }
            $lines = $respText -split "`r`n"
            if ($lines.Count -gt 0 -and $lines[0] -match '^HTTP/\d\.\d\s+(\d{3})\s*(.*)$') {
                $httpStatus = [int]$Matches[1]
                $httpStatusText = $Matches[2].Trim()
            }
            foreach ($line in $lines) {
                if ($line -match '^([^:]+):\s*(.*)$') {
                    $hName = $Matches[1].Trim()
                    $hVal = $Matches[2].Trim()
                    if ($hName -notmatch '^(?i)(Proxy-Authorization|Authorization)$') {
                        $rawHeaders[$hName] = $hVal
                    }
                    if ($hName -match '^(?i)Proxy-Authenticate$') {
                        $scheme = ($hVal -split '\s+')[0]
                        if (-not [string]::IsNullOrEmpty($scheme)) {
                            $proxyAuthSchemes += $scheme
                        }
                    }
                }
            }
            if ($httpStatus -eq 407) {
                $proxyAuthReq = $true
                $sw.Stop()
                return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose `
                    -ProxyUsed $proxyDisplay -DnsResolved $true -ResolvedIPs $resolvedIPs -TcpConnected $true `
                    -HttpStatus 407 -HttpStatusText $httpStatusText -ProxyAuthRequired $true -ProxyAuthSchemes $proxyAuthSchemes `
                    -LatencyMs ([int]$sw.ElapsedMilliseconds) -Status 'Critical' `
                    -ErrorDetail "Proxy rejected HTTP CONNECT with 407 Proxy Authentication Required ($($proxyAuthSchemes -join ', '))." `
                    -RawHeaders $rawHeaders)
            }
            if ($httpStatus -lt 200 -or $httpStatus -ge 300) {
                $sw.Stop()
                return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose `
                    -ProxyUsed $proxyDisplay -DnsResolved $true -ResolvedIPs $resolvedIPs -TcpConnected $true `
                    -HttpStatus $httpStatus -HttpStatusText $httpStatusText -LatencyMs ([int]$sw.ElapsedMilliseconds) `
                    -Status 'Critical' -ErrorDetail "Proxy CONNECT failed: HTTP $httpStatus $httpStatusText" -RawHeaders $rawHeaders)
            }
        }

        $activeStream = $stream

        # Step 3: TLS Handshake + Certificate inspection for HTTPS (thread-safe local closure state)
        if ($isHttps) {
            $tlsState = @{
                Errors = [System.Net.Security.SslPolicyErrors]::None
                Cert   = $null
            }
            $certCallback = ([System.Net.Security.RemoteCertificateValidationCallback]{
                param($sender, $certificate, $chain, $sslPolicyErrors)
                $tlsState.Errors = $sslPolicyErrors
                if ($null -ne $certificate) {
                    $tlsState.Cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($certificate)
                }
                return $true
            }).GetNewClosure()
            $sslStream = New-Object System.Net.Security.SslStream($stream, $false, $certCallback)
            $protocols = [System.Security.Authentication.SslProtocols]::Tls12
            $hasTls13 = $false
            try {
                $protocols = $protocols -bor [System.Security.Authentication.SslProtocols]::Tls13
                $hasTls13 = $true
            } catch {
                # TLS 1.3 enum value unavailable on older .NET 4.x
            }
            try {
                $sslStream.AuthenticateAsClient($targetHost, $null, $protocols, $false)
            } catch {
                if ($hasTls13) {
                    # Retry with TLS 1.2 only for older .NET/OS stacks that reject Tls13 flag at handshake time
                    $sslStream.AuthenticateAsClient($targetHost, $null, [System.Security.Authentication.SslProtocols]::Tls12, $false)
                } else {
                    throw
                }
            }
            $tlsProtocol = [string]$sslStream.SslProtocol
            $certValid = ($tlsState.Errors -eq [System.Net.Security.SslPolicyErrors]::None)
            if ($null -ne $tlsState.Cert) {
                $certSubject = [string]$tlsState.Cert.Subject
                $certIssuer = [string]$tlsState.Cert.Issuer
                $certThumbprint = [string]$tlsState.Cert.Thumbprint
                $certNotAfter = $tlsState.Cert.NotAfter.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                # Internal HTTPS WSUS legitimately uses a corporate enterprise CA — do not flag as MITM
                if ($EndpointName -notlike 'WSUS*') {
                    $insp = Test-WUTKnownSslInspectionIssuer -Issuer $certIssuer -ExpectedCorporateCA $ExpectedCorporateCA
                    $sslInspection = $insp.IsInspection
                    $sslVendor = $insp.Vendor
                }
                if (-not $certValid -and $tlsState.Errors.ToString() -match 'RemoteCertificateChainErrors') {
                    $rootCaTrusted = $false
                }
            }
            if (-not $certValid) {
                $errorDetail = "TLS certificate validation errors: $($tlsState.Errors)"
            }
            $activeStream = $sslStream
        }

        # Step 4: HTTP Request (HEAD or GET with Range header for CDN tests)
        $requestTarget = if ($useProxy -and -not $isHttps) { $Url } else { $uri.PathAndQuery }
        if ([string]::IsNullOrEmpty($requestTarget)) { $requestTarget = '/' }
        $method = if ($CheckRange) { 'GET' } else { 'HEAD' }
        $reqLines = @(
            "$method $requestTarget HTTP/1.1",
            "Host: $($uri.Authority)",
            "User-Agent: Windows-Update-Agent/10.0 WU-T/1.1",
            "Connection: close"
        )
        if ($CheckRange) {
            $reqLines += 'Range: bytes=0-1023'
        }
        $httpReq = ($reqLines -join "`r`n") + "`r`n`r`n"
        $reqBytes = [System.Text.Encoding]::ASCII.GetBytes($httpReq)
        $activeStream.Write($reqBytes, 0, $reqBytes.Length)
        $activeStream.Flush()

        $headerBlock = Read-WUTHttpHeaderBlock -Stream $activeStream -MaxBytes 16384
        if (-not [string]::IsNullOrEmpty($headerBlock)) {
            $hLines = $headerBlock -split "`r`n"
            if ($hLines.Count -gt 0 -and $hLines[0] -match '^HTTP/\d\.\d\s+(\d{3})\s*(.*)$') {
                $httpStatus = [int]$Matches[1]
                $httpStatusText = $Matches[2].Trim()
            }
            foreach ($line in $hLines) {
                if ($line -match '^([^:]+):\s*(.*)$') {
                    $hn = $Matches[1].Trim()
                    $hv = $Matches[2].Trim()
                    if ($hn -notmatch '^(?i)(Proxy-Authorization|Authorization)$') {
                        $rawHeaders[$hn] = $hv
                    }
                    if ($hn -match '^(?i)Proxy-Authenticate$') {
                        $sch = ($hv -split '\s+')[0]
                        if (-not [string]::IsNullOrEmpty($sch)) { $proxyAuthSchemes += $sch }
                    }
                }
            }
        }

        if ($CheckRange) {
            if ($httpStatus -eq 206) {
                $rangeSupported = $true
            } elseif ($httpStatus -eq 200) {
                $rangeSupported = $false
            }
        }

        if ($httpStatus -eq 407) {
            $proxyAuthReq = $true
            $status = 'Critical'
            $errorDetail = "HTTP 407 Proxy Authentication Required ($($proxyAuthSchemes -join ', '))."
        } elseif ($isHttps -and -not $certValid) {
            $status = 'Critical'
        } elseif ($httpStatus -eq 0) {
            $status = 'Critical'
            $errorDetail = 'Connected but received empty HTTP response.'
        } elseif ($httpStatus -ge 500 -or $httpStatus -eq 403) {
            $status = 'Fail'
            $errorDetail = "HTTP $httpStatus $httpStatusText returned."
        } elseif ($CheckRange -and $rangeSupported -eq $false) {
            $status = 'Fail'
            $errorDetail = 'CDN endpoint returned HTTP 200 instead of 206 Partial Content; proxy may be stripping HTTP Range headers.'
        } elseif ($isHttps -and $sslInspection -and $rootCaTrusted) {
            $status = 'Warning'
        } else {
            # Note: MU metadata/WSUS roots legitimately return 200/301/302/400/404 on bare HEAD requests
            $status = 'Pass'
        }
    } catch {
        $status = 'Critical'
        $errorDetail = $_.Exception.Message
    } finally {
        if ($null -ne $sslStream) { try { $sslStream.Dispose() } catch {} }
        if ($null -ne $stream) { try { $stream.Dispose() } catch {} }
        if ($null -ne $client) { try { $client.Close() } catch {} }
    }

    $sw.Stop()
    return (New-WUTEndpointResult -Profile $Profile -Endpoint $EndpointName -Url $Url -Purpose $Purpose `
        -ProxyUsed $proxyDisplay -DnsResolved $dnsResolved -ResolvedIPs $resolvedIPs -TcpConnected $tcpConnected `
        -HttpStatus $httpStatus -HttpStatusText $httpStatusText -RangeSupported $rangeSupported `
        -TlsProtocol $tlsProtocol -CertSubject $certSubject -CertIssuer $certIssuer `
        -CertThumbprint $certThumbprint -CertNotAfter $certNotAfter -CertValid $certValid `
        -SslInspectionDetected $sslInspection -SslInspectionVendor $sslVendor -RootCaTrusted $rootCaTrusted `
        -ProxyAuthRequired $proxyAuthReq -ProxyAuthSchemes $proxyAuthSchemes `
        -LatencyMs ([int]$sw.ElapsedMilliseconds) -Status $status -ErrorDetail $errorDetail -RawHeaders $rawHeaders)
}

function Invoke-WUTProcessWithTimeout {
    param(
        [Parameter(Mandatory = $true)][string]$FilePath,
        [string]$Arguments = '',
        [int]$TimeoutSeconds = 30
    )

    $psi = New-Object System.Diagnostics.ProcessStartInfo
    $psi.FileName = $FilePath
    $psi.Arguments = $Arguments
    $psi.RedirectStandardOutput = $true
    $psi.RedirectStandardError = $true
    $psi.UseShellExecute = $false
    $psi.CreateNoWindow = $true

    $proc = New-Object System.Diagnostics.Process
    $proc.StartInfo = $psi

    try {
        $null = $proc.Start()
        $outTask = $proc.StandardOutput.ReadToEndAsync()
        $errTask = $proc.StandardError.ReadToEndAsync()
        $exited = $proc.WaitForExit([Math]::Max(1000, $TimeoutSeconds * 1000))
        if (-not $exited) {
            try { $proc.Kill() } catch {}
            return [PSCustomObject]@{
                ExitCode = -1
                StdOut   = ''
                StdErr   = "Process timed out after ${TimeoutSeconds}s"
                TimedOut = $true
            }
        }
        $stdOut = $outTask.GetAwaiter().GetResult()
        $stdErr = $errTask.GetAwaiter().GetResult()
        return [PSCustomObject]@{
            ExitCode = $proc.ExitCode
            StdOut   = $stdOut
            StdErr   = $stdErr
            TimedOut = $false
        }
    } catch {
        return [PSCustomObject]@{
            ExitCode = -2
            StdOut   = ''
            StdErr   = $_.Exception.Message
            TimedOut = $false
        }
    } finally {
        if ($null -ne $proc) { try { $proc.Dispose() } catch {} }
    }
}

function Invoke-WUTWuaWorker {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('History', 'Offline', 'Online')]
        [string]$Mode,
        [int]$TimeoutSeconds = 60
    )

    $tempDir = Join-Path ([System.IO.Path]::GetTempPath()) ('WU-T-WUA-' + [guid]::NewGuid().ToString('N').Substring(0, 8))
    $workerPath = Join-Path $tempDir 'worker.ps1'
    $resultPath = Join-Path $tempDir 'result.json'
    $stagePath = Join-Path $tempDir 'stages.jsonl'
    $proc = $null
    $stageLines = @()
    $stageLast = ''

    try {
        $null = New-Item -ItemType Directory -Path $tempDir -Force -ErrorAction Stop
        $workerCode = @"
`$ErrorActionPreference = 'Stop'
function Set-WuaStage([string]`$Name) {
    `$entry = [PSCustomObject]@{ Timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'); Stage = `$Name }
    (`$entry | ConvertTo-Json -Compress) | Add-Content -LiteralPath '$stagePath' -Encoding UTF8
}
Set-WuaStage 'Worker started'
try {
    `$lastSearch = ''
    `$lastInstall = ''
    if ('$Mode' -eq 'History') {
        Set-WuaStage 'Querying AutoUpdate timestamps'
        try {
            `$au = New-Object -ComObject Microsoft.Update.AutoUpdate
            if (`$au.Results.LastSearchSuccessDate) { `$lastSearch = ([datetime]`$au.Results.LastSearchSuccessDate).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
            if (`$au.Results.LastInstallationSuccessDate) { `$lastInstall = ([datetime]`$au.Results.LastInstallationSuccessDate).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ') }
        } catch {}
    }
    Set-WuaStage 'Creating Microsoft.Update.Session'
    `$session = New-Object -ComObject Microsoft.Update.Session
    Set-WuaStage 'CreateUpdateSearcher'
    `$searcher = `$session.CreateUpdateSearcher()
    if ('$Mode' -eq 'History') {
        Set-WuaStage 'GetTotalHistoryCount'
        `$total = [int]`$searcher.GetTotalHistoryCount()
        `$take = [Math]::Min(`$total, 200)
        `$items = @()
        if (`$take -gt 0) {
            Set-WuaStage 'QueryHistory'
            `$col = `$searcher.QueryHistory(0, `$take)
            Set-WuaStage 'Enumerating history'
            for (`$i = 0; `$i -lt `$col.Count; `$i++) {
                `$e = `$col.Item(`$i)
                `$hr = '0x{0:x8}' -f ([BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]`$e.HResult), 0))
                `$uid = ''
                try { `$uid = [string]`$e.UpdateIdentity.UpdateID } catch {}
                `$items += [PSCustomObject]@{
                    Date       = ([datetime]`$e.Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                    Operation  = [int]`$e.Operation
                    ResultCode = [int]`$e.ResultCode
                    HResult    = `$hr
                    Title      = [string]`$e.Title
                    UpdateId   = `$uid
                }
            }
        }
        `$outObj = [PSCustomObject]@{
            Available              = `$true
            Success                = `$true
            TimedOut               = `$false
            Mode                   = '$Mode'
            Total                  = `$total
            Inspected              = `$take
            LastSearchSuccessDate  = `$lastSearch
            LastInstallSuccessDate = `$lastInstall
            History                = `$items
            Error                  = ''
        }
    } else {
        if ('$Mode' -eq 'Offline') {
            `$searcher.Online = `$false
            Set-WuaStage 'Offline Search'
        } else {
            Set-WuaStage 'Online Search'
        }
        `$res = `$searcher.Search("IsInstalled=0 and Type='Software'")
        Set-WuaStage 'Enumerating updates'
        `$uList = @()
        `$maxU = [Math]::Min(30, [int]`$res.Updates.Count)
        for (`$i = 0; `$i -lt `$maxU; `$i++) {
            `$u = `$res.Updates.Item(`$i)
            `$uList += [PSCustomObject]@{
                Title        = [string]`$u.Title
                KBs          = @(`$u.KBArticleIDs)
                IsDownloaded = [bool]`$u.IsDownloaded
                IsInstalled  = [bool]`$u.IsInstalled
            }
        }
        `$outObj = [PSCustomObject]@{
            Available   = `$true
            Success     = `$true
            TimedOut    = `$false
            Mode        = '$Mode'
            ResultCode  = [int]`$res.ResultCode
            UpdateCount = [int]`$res.Updates.Count
            Entries     = `$uList
            Error       = ''
        }
    }
    Set-WuaStage 'Writing result'
    (`$outObj | ConvertTo-Json -Depth 7) | Set-Content -LiteralPath '$resultPath' -Encoding UTF8
    Set-WuaStage 'Completed'
    exit 0
} catch {
    Set-WuaStage ('Error: ' + `$_.Exception.Message)
    ([PSCustomObject]@{ Available = `$false; Success = `$false; TimedOut = `$false; Mode = '$Mode'; Error = `$_.Exception.Message; History = @(); Entries = @() } | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath '$resultPath' -Encoding UTF8
    exit 1
}
"@
        Set-Content -LiteralPath $workerPath -Value $workerCode -Encoding UTF8
        $psExe = Join-Path $PSHOME 'powershell.exe'
        if (-not (Test-Path -LiteralPath $psExe)) { $psExe = 'powershell.exe' }

        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName = $psExe
        $psi.Arguments = "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$workerPath`""
        $psi.UseShellExecute = $false
        $psi.CreateNoWindow = $true
        $psi.RedirectStandardError = $true

        $proc = New-Object System.Diagnostics.Process
        $proc.StartInfo = $psi
        $null = $proc.Start()

        $timeoutMs = [Math]::Max(5000, $TimeoutSeconds * 1000)
        $exited = $proc.WaitForExit($timeoutMs)

        if (Test-Path -LiteralPath $stagePath) {
            $stageLines = @(Get-Content -LiteralPath $stagePath -ErrorAction SilentlyContinue)
            if ($stageLines.Count -gt 0) {
                try { $stageLast = ($stageLines[-1] | ConvertFrom-Json).Stage } catch {}
            }
        }

        if (-not $exited) {
            try { $proc.Kill() } catch {}
            return [PSCustomObject]@{
                Available              = $false
                Success                = $false
                TimedOut               = $true
                Mode                   = $Mode
                LastStage              = if ($stageLast) { $stageLast } else { 'Worker startup' }
                Stages                 = $stageLines
                LastSearchSuccessDate  = ''
                LastInstallSuccessDate = ''
                UpdateCount            = 0
                ResultCode             = -1
                History                = @()
                Entries                = @()
                Error                  = "WUA $Mode worker timed out after ${TimeoutSeconds}s (last stage: $(if ($stageLast) { $stageLast } else { 'Worker startup' }))."
            }
        }

        if (-not (Test-Path -LiteralPath $resultPath)) {
            $errOut = ''
            try { $errOut = $proc.StandardError.ReadToEnd() } catch {}
            return [PSCustomObject]@{
                Available              = $false
                Success                = $false
                TimedOut               = $false
                Mode                   = $Mode
                LastStage              = $stageLast
                Stages                 = $stageLines
                LastSearchSuccessDate  = ''
                LastInstallSuccessDate = ''
                UpdateCount            = 0
                ResultCode             = -1
                History                = @()
                Entries                = @()
                Error                  = "WUA $Mode worker exited without output: $errOut"
            }
        }

        $parsed = Get-Content -LiteralPath $resultPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $parsed | Add-Member -NotePropertyName LastStage -NotePropertyValue $stageLast -Force
        $parsed | Add-Member -NotePropertyName Stages -NotePropertyValue $stageLines -Force
        return $parsed
    } catch {
        return [PSCustomObject]@{
            Available              = $false
            Success                = $false
            TimedOut               = $false
            Mode                   = $Mode
            LastStage              = $stageLast
            Stages                 = $stageLines
            LastSearchSuccessDate  = ''
            LastInstallSuccessDate = ''
            UpdateCount            = 0
            ResultCode             = -1
            History                = @()
            Entries                = @()
            Error                  = $_.Exception.Message
        }
    } finally {
        if ($null -ne $proc) { try { $proc.Dispose() } catch {} }
        Remove-Item -LiteralPath $tempDir -Recurse -Force -ErrorAction SilentlyContinue
    }
}

function Get-WUTDefaultProviders {
    $isWin = Test-WUTIsWindowsPlatform

    $rawDefault = @{
        GetOSInfo = {
            if (-not $isWin) {
                return [PSCustomObject]@{
                    Hostname       = [string][System.Environment]::MachineName
                    Domain         = 'NON-WINDOWS'
                    Caption        = 'Non-Windows Host'
                    Version        = [string][System.Environment]::OSVersion.Version
                    BuildNumber    = '0'
                    InstallationType = 'Unknown'
                    LastBootUpTime = (Get-Date).AddDays(-1)
                    Architecture   = 'x64'
                    IsServer2012R2 = $false
                    IsServer2016   = $false
                    PSVersion      = [string]$PSVersionTable.PSVersion
                }
            }
            $os = $null
            $cs = $null
            try {
                $os = Get-CimInstance -ClassName Win32_OperatingSystem -ErrorAction Stop
                $cs = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
            } catch {
                $os = Get-WmiObject -Class Win32_OperatingSystem -ErrorAction SilentlyContinue
                $cs = Get-WmiObject -Class Win32_ComputerSystem -ErrorAction SilentlyContinue
            }
            $build = if ($os) { [string]$os.BuildNumber } else { '' }
            $ver = if ($os) { [string]$os.Version } else { '' }
            $installType = 'Full'
            try {
                $nt = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name InstallationType -ErrorAction SilentlyContinue
                if ($nt -and $nt.InstallationType) { $installType = [string]$nt.InstallationType }
            } catch {}
            $lastBoot = (Get-Date)
            if ($os -and $os.LastBootUpTime) {
                if ($os.LastBootUpTime -is [datetime]) {
                    $lastBoot = $os.LastBootUpTime
                } else {
                    try { $lastBoot = [System.Management.ManagementDateTimeConverter]::ToDateTime($os.LastBootUpTime) } catch {}
                }
            }
            return [PSCustomObject]@{
                Hostname         = if ($cs -and $cs.Name) { [string]$cs.Name } else { [string]$env:COMPUTERNAME }
                Domain           = if ($cs -and $cs.Domain) { [string]$cs.Domain } else { 'WORKGROUP' }
                Caption          = if ($os) { [string]$os.Caption } else { 'Windows Server' }
                Version          = $ver
                BuildNumber      = $build
                InstallationType = $installType
                LastBootUpTime   = $lastBoot
                Architecture     = if ($os) { [string]$os.OSArchitecture } else { '64-bit' }
                IsServer2012R2   = ($ver -like '6.3.*')
                IsServer2016     = ($build -eq '14393')
                PSVersion        = [string]$PSVersionTable.PSVersion
            }
        }

        IsElevated = {
            if (-not $isWin) { return $false }
            try {
                $id = [Security.Principal.WindowsIdentity]::GetCurrent()
                $principal = New-Object Security.Principal.WindowsPrincipal($id)
                return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
            } catch {
                return $false
            }
        }

        GetLanguageMode = {
            return [string]$ExecutionContext.SessionState.LanguageMode
        }

        GetRegistryValues = {
            param([string]$Path)
            if (-not $isWin) { return @{} }
            if (-not (Test-Path -LiteralPath $Path)) { return $null }
            try {
                $props = Get-ItemProperty -LiteralPath $Path -ErrorAction Stop
                $ht = @{}
                foreach ($p in $props.PSObject.Properties) {
                    if ($p.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$') {
                        $ht[$p.Name] = $p.Value
                    }
                }
                return $ht
            } catch {
                return $null
            }
        }

        GetRegistryBinary = {
            param([string]$Path, [string]$Name)
            if (-not $isWin) { return $null }
            try {
                $val = (Get-ItemProperty -LiteralPath $Path -Name $Name -ErrorAction Stop).$Name
                if ($val -is [byte[]]) { return $val }
                return $null
            } catch {
                return $null
            }
        }

        TestRegistryPath = {
            param([string]$Path)
            if (-not $isWin) { return $false }
            return (Test-Path -LiteralPath $Path)
        }

        GetServiceInfo = {
            param([string]$Name)
            if (-not $isWin) { return $null }
            $svc = Get-Service -Name $Name -ErrorAction SilentlyContinue
            if ($null -eq $svc) { return $null }
            $wmi = $null
            try {
                $wmi = Get-CimInstance -ClassName Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
            } catch {
                $wmi = Get-WmiObject -Class Win32_Service -Filter "Name='$Name'" -ErrorAction SilentlyContinue
            }
            $sddl = ''
            if ($Name -in @('wuauserv', 'bits')) {
                try {
                    $sd = Invoke-WUTProcessWithTimeout -FilePath 'sc.exe' -Arguments "sdshow $Name" -TimeoutSeconds 5
                    if ($sd.ExitCode -eq 0) { $sddl = $sd.StdOut.Trim() }
                } catch {}
            }
            return [PSCustomObject]@{
                Name        = [string]$svc.Name
                DisplayName = [string]$svc.DisplayName
                Status      = [string]$svc.Status
                StartType   = if ($wmi -and $wmi.StartMode) { [string]$wmi.StartMode } else { [string]$svc.StartType }
                StartName   = if ($wmi) { [string]$wmi.StartName } else { '' }
                PathName    = if ($wmi) { [string]$wmi.PathName } else { '' }
                Sddl        = $sddl
            }
        }

        GetServicesInfo = {
            param([string[]]$Names)
            if (-not $isWin) { return @{} }
            $result = @{}
            if ($null -eq $Names -or $Names.Count -eq 0) { return $result }
            $filter = (@($Names | ForEach-Object { "Name='$_'" })) -join ' OR '
            $wmiMap = @{}
            try {
                $allWmi = Get-CimInstance -ClassName Win32_Service -Filter $filter -ErrorAction Stop
                foreach ($w in $allWmi) { $wmiMap[([string]$w.Name).ToLowerInvariant()] = $w }
            } catch {
                try {
                    $allWmi = Get-WmiObject -Class Win32_Service -Filter $filter -ErrorAction SilentlyContinue
                    foreach ($w in $allWmi) { $wmiMap[([string]$w.Name).ToLowerInvariant()] = $w }
                } catch {}
            }
            foreach ($n in $Names) {
                $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
                if ($null -eq $svc) { continue }
                $wmi = $wmiMap[$n.ToLowerInvariant()]
                $sddl = ''
                if ($n -in @('wuauserv', 'bits')) {
                    try {
                        $sd = Invoke-WUTProcessWithTimeout -FilePath 'sc.exe' -Arguments "sdshow $n" -TimeoutSeconds 5
                        if ($sd.ExitCode -eq 0) { $sddl = $sd.StdOut.Trim() }
                    } catch {}
                }
                $result[$n] = [PSCustomObject]@{
                    Name        = [string]$svc.Name
                    DisplayName = [string]$svc.DisplayName
                    Status      = [string]$svc.Status
                    StartType   = if ($wmi -and $wmi.StartMode) { [string]$wmi.StartMode } else { [string]$svc.StartType }
                    StartName   = if ($wmi) { [string]$wmi.StartName } else { '' }
                    PathName    = if ($wmi) { [string]$wmi.PathName } else { '' }
                    Sddl        = $sddl
                }
            }
            return $result
        }

        GetDiskSpace = {
            if (-not $isWin) { return @() }
            $list = @()
            try {
                $vols = Get-CimInstance -ClassName Win32_LogicalDisk -Filter 'DriveType=3' -ErrorAction Stop
                foreach ($v in $vols) {
                    $sizeGB = if ($v.Size -gt 0) { [math]::Round($v.Size / 1GB, 2) } else { 0 }
                    $freeGB = if ($v.FreeSpace -gt 0) { [math]::Round($v.FreeSpace / 1GB, 2) } else { 0 }
                    $freePct = if ($v.Size -gt 0) { [math]::Round(($v.FreeSpace / $v.Size) * 100, 1) } else { 0 }
                    $list += [PSCustomObject]@{
                        Drive     = [string]$v.DeviceID
                        Label     = [string]$v.VolumeName
                        SizeGB    = $sizeGB
                        FreeGB    = $freeGB
                        FreePct   = $freePct
                    }
                }
            } catch {}
            return $list
        }

        GetWinREInfo = {
            if (-not $isWin) { return $null }
            try {
                $vols = @(Get-CimInstance -ClassName Win32_Volume -Filter 'DriveType=3' -ErrorAction Stop)
                $efiVol = $null
                $candidates = @()
                foreach ($v in $vols) {
                    $fs = ([string]$v.FileSystem).ToUpperInvariant()
                    $lbl = [string]$v.Label
                    $noDrive = [string]::IsNullOrEmpty($v.DriveLetter)
                    if ($fs -eq 'FAT32' -and $noDrive -and $v.Capacity -gt 0 -and $v.Capacity -le 512MB) {
                        # EFI System Partition is normally FAT32 (~100 MB) and intentionally has <100 MB free
                        $efiVol = $v
                        continue
                    }
                    $isWinRe = ($lbl -match '(?i)WinRE|Recovery|Windows RE') -or ($noDrive -and $fs -eq 'NTFS' -and $v.Capacity -gt 0 -and $v.Capacity -lt 4GB)
                    if ($isWinRe) {
                        $candidates += $v
                    }
                }
                if ($candidates.Count -gt 0) {
                    # Prefer explicitly labeled Recovery volume, otherwise largest NTFS hidden recovery volume
                    $picked = $candidates | Where-Object { [string]$_.Label -match '(?i)WinRE|Recovery|Windows RE' } | Select-Object -First 1
                    if ($null -eq $picked) {
                        $picked = $candidates | Sort-Object Capacity -Descending | Select-Object -First 1
                    }
                    return [PSCustomObject]@{
                        Label       = if ($picked.Label) { [string]$picked.Label } else { 'Recovery/WinRE Partition' }
                        FileSystem  = [string]$picked.FileSystem
                        SizeMB      = [math]::Round($picked.Capacity / 1MB, 1)
                        FreeMB      = [math]::Round($picked.FreeSpace / 1MB, 1)
                        DriveLetter = [string]$picked.DriveLetter
                        EfiFreeMB   = if ($efiVol) { [math]::Round($efiVol.FreeSpace / 1MB, 1) } else { $null }
                    }
                }
            } catch {}
            return $null
        }

        GetHotFixes = {
            if (-not $isWin) { return @() }
            try {
                # Return ALL installed hotfixes (never truncate — 2012 R2 SHA-2 KBs from 2019 must remain visible!)
                return @(Get-HotFix -ErrorAction SilentlyContinue | Sort-Object InstalledOn -Descending | ForEach-Object {
                    [PSCustomObject]@{
                        HotFixID    = [string]$_.HotFixID
                        Description = [string]$_.Description
                        InstalledOn = if ($_.InstalledOn) { $_.InstalledOn } else { $null }
                    }
                })
            } catch {
                return @()
            }
        }

        GetTimeSyncInfo = {
            if (-not $isWin) { return $null }
            $res = Invoke-WUTProcessWithTimeout -FilePath 'w32tm.exe' -Arguments '/query /status' -TimeoutSeconds 10
            $offsetSec = 0
            $source = ''
            if ($res.ExitCode -eq 0 -and $res.StdOut) {
                if ($res.StdOut -match '(?i)Source:\s*(.+)') { $source = $Matches[1].Trim() }
                if ($res.StdOut -match '(?i)Phase Offset:\s*([+\-]?[\d\.]+)\s*s') {
                    $offsetSec = [math]::Abs([double]$Matches[1])
                }
            }
            return [PSCustomObject]@{
                Available     = ($res.ExitCode -eq 0)
                Source        = $source
                OffsetSeconds = $offsetSec
                RawOutput     = $res.StdOut
            }
        }

        InvokeProcess = {
            param([string]$FilePath, [string]$Arguments = '', [int]$TimeoutSeconds = 30)
            return (Invoke-WUTProcessWithTimeout -FilePath $FilePath -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds)
        }

        GetWinHttpProxy = {
            if (-not $isWin) { return $null }
            $netshRes = Invoke-WUTProcessWithTimeout -FilePath 'netsh.exe' -Arguments 'winhttp show proxy' -TimeoutSeconds 10
            $regBytes = $null
            try {
                $regBytes = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings\Connections' -Name 'WinHttpSettings' -ErrorAction Stop).WinHttpSettings
            } catch {}
            $parsed = Parse-WUTWinHttpSettingsBinary -Bytes $regBytes
            return [PSCustomObject]@{
                NetshOutput = $netshRes.StdOut
                NetshExit   = $netshRes.ExitCode
                Parsed      = $parsed.Parsed
                AccessType  = $parsed.AccessType
                ProxyServer = Invoke-WUTSanitizeProxyUrl -Value $parsed.ProxyServer
                BypassList  = $parsed.BypassList
                AutoConfig  = Invoke-WUTSanitizeProxyUrl -Value $parsed.AutoConfig
                AutoDetect  = $parsed.AutoDetect
            }
        }

        GetPacContent = {
            param([string]$Url, [int]$TimeoutSeconds = 8, [int]$MaxBytes = 262144)
            $resp = $null
            $rStream = $null
            $ms = $null
            try {
                $req = [System.Net.HttpWebRequest]::Create($Url)
                $req.Method = 'GET'
                $req.Timeout = [Math]::Max(2000, $TimeoutSeconds * 1000)
                $req.ReadWriteTimeout = [Math]::Max(2000, $TimeoutSeconds * 1000)
                $req.Proxy = $null
                $req.AllowAutoRedirect = $true
                $req.UserAgent = 'WU-T/1.1'
                $resp = $req.GetResponse()
                $code = [int]$resp.StatusCode
                $rStream = $resp.GetResponseStream()
                $ms = New-Object System.IO.MemoryStream
                $buf = New-Object byte[] 4096
                while ($ms.Length -lt $MaxBytes) {
                    $take = [Math]::Min($buf.Length, ($MaxBytes - [int]$ms.Length))
                    $n = $rStream.Read($buf, 0, $take)
                    if ($n -le 0) { break }
                    $ms.Write($buf, 0, $n)
                }
                $body = [System.Text.Encoding]::UTF8.GetString($ms.GetBuffer(), 0, [int]$ms.Length)
                return [PSCustomObject]@{ Reachable = ($code -ge 200 -and $code -lt 400); HttpStatus = $code; Body = $body; Error = '' }
            } catch [System.Net.WebException] {
                $code = 0
                if ($_.Exception.Response) {
                    try { $code = [int]$_.Exception.Response.StatusCode } catch {}
                }
                return [PSCustomObject]@{ Reachable = $false; HttpStatus = $code; Body = ''; Error = $_.Exception.Message }
            } catch {
                return [PSCustomObject]@{ Reachable = $false; HttpStatus = 0; Body = ''; Error = $_.Exception.Message }
            } finally {
                if ($null -ne $ms) { try { $ms.Dispose() } catch {} }
                if ($null -ne $rStream) { try { $rStream.Dispose() } catch {} }
                if ($null -ne $resp) { try { $resp.Close() } catch {} }
            }
        }

        GetBitsJobs = {
            if (-not $isWin) { return @() }
            try {
                if (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue) {
                    $jobs = Get-BitsTransfer -AllUsers -ErrorAction Stop
                    return @($jobs | ForEach-Object {
                        [PSCustomObject]@{
                            JobId        = [string]$_.JobId
                            DisplayName  = [string]$_.DisplayName
                            JobState     = [string]$_.JobState
                            ErrorContext = [string]$_.ErrorContext
                            ErrorCode    = if ($_.ErrorCondition) { [string]$_.ErrorCondition } else { '' }
                            ErrorDesc    = [string]$_.ErrorDescription
                            RemoteUrls   = @($_.FileList | ForEach-Object { [string]$_.RemoteName })
                        }
                    })
                }
            } catch {}
            $ba = Invoke-WUTProcessWithTimeout -FilePath 'bitsadmin.exe' -Arguments '/list /allusers /verbose' -TimeoutSeconds 15
            return @([PSCustomObject]@{
                JobId        = 'bitsadmin'
                DisplayName  = 'bitsadmin raw'
                JobState     = if ($ba.ExitCode -eq 0) { 'RawOutput' } else { 'Unavailable' }
                ErrorContext = ''
                ErrorCode    = ''
                ErrorDesc    = $ba.StdOut
                RemoteUrls   = @()
            })
        }

        GetEventLogEntries = {
            param([string]$LogName, [datetime]$StartTime, [int]$MaxEvents = 50, [int[]]$Ids = @())
            if (-not $isWin) { return @() }
            try {
                $filter = @{ LogName = $LogName; StartTime = $StartTime }
                if ($Ids -and $Ids.Count -gt 0) { $filter['Id'] = $Ids }
                return @(Get-WinEvent -FilterHashtable $filter -MaxEvents $MaxEvents -ErrorAction Stop | ForEach-Object {
                    [PSCustomObject]@{
                        TimeCreated  = $_.TimeCreated.ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
                        LogName      = $LogName
                        Id           = [int]$_.Id
                        Level        = [string]$_.LevelDisplayName
                        ProviderName = [string]$_.ProviderName
                        Message      = [string]$_.Message
                    }
                })
            } catch {
                return @()
            }
        }

        GetFileContentTail = {
            param([string]$Path, [int]$TailLines = 200)
            if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return @() }
            try {
                return @(Get-Content -LiteralPath $Path -Tail $TailLines -ErrorAction Stop)
            } catch {
                return @()
            }
        }

        TestFilePath = {
            param([string]$Path)
            return (Test-Path -LiteralPath $Path)
        }

        GetDirectorySize = {
            param([string]$Path)
            if (-not (Test-Path -LiteralPath $Path)) { return [int64]0 }
            [int64]$total = 0
            $stack = New-Object System.Collections.Generic.Stack[System.IO.DirectoryInfo]
            try {
                $stack.Push((New-Object System.IO.DirectoryInfo($Path)))
                while ($stack.Count -gt 0) {
                    $dir = $stack.Pop()
                    try {
                        foreach ($fi in $dir.EnumerateFiles()) {
                            $total += $fi.Length
                        }
                    } catch {}
                    try {
                        foreach ($sub in $dir.EnumerateDirectories()) {
                            $stack.Push($sub)
                        }
                    } catch {}
                }
            } catch {
                return [int64]0
            }
            return $total
        }

        ResolveDns = {
            param([string]$HostName)
            try {
                $addrs = [System.Net.Dns]::GetHostAddresses($HostName)
                return @($addrs | ForEach-Object { $_.IPAddressToString })
            } catch {
                return @()
            }
        }

        InvokeEndpointProbe = {
            param(
                [string]$Profile,
                [string]$EndpointName,
                [string]$Url,
                [string]$Purpose,
                [string]$ProxyUrl = '',
                [bool]$CheckRange = $false,
                [int]$TimeoutSeconds = 12,
                [string]$ExpectedCorporateCA = ''
            )
            return (Invoke-WUTRawEndpointProbe -Profile $Profile -EndpointName $EndpointName -Url $Url -Purpose $Purpose `
                -ProxyUrl $ProxyUrl -CheckRange $CheckRange -TimeoutSeconds $TimeoutSeconds -ExpectedCorporateCA $ExpectedCorporateCA)
        }

        GetWuaHistory = {
            param([int]$TimeoutSeconds = 60)
            if (-not $isWin) { return $null }
            return (Invoke-WUTWuaWorker -Mode 'History' -TimeoutSeconds $TimeoutSeconds)
        }

        InvokeWuaOfflineSearch = {
            param([int]$TimeoutSeconds = 60)
            if (-not $isWin) { return $null }
            return (Invoke-WUTWuaWorker -Mode 'Offline' -TimeoutSeconds $TimeoutSeconds)
        }

        InvokeWuaSearch = {
            param([int]$TimeoutSeconds = 90)
            if (-not $isWin) { return $null }
            return (Invoke-WUTWuaWorker -Mode 'Online' -TimeoutSeconds $TimeoutSeconds)
        }

        InvokeSystemProbe = {
            param([array]$Endpoints, [string]$ProxyServer, [string]$BypassList, [int]$TimeoutSeconds = 60)
            if (-not $isWin) { return @() }
            $taskName = 'WU-T-SystemProbe-' + ([guid]::NewGuid().ToString('N').Substring(0, 8))
            $baseDir = Join-Path $env:ProgramData 'WU-T\SystemProbe'
            $payloadPath = Join-Path $baseDir "$taskName.ps1"
            $outPath = Join-Path $baseDir "$taskName.json"
            $cfgPath = Join-Path $baseDir "$taskName-cfg.json"

            try {
                if (-not (Test-Path -LiteralPath $baseDir)) {
                    $null = New-Item -ItemType Directory -Path $baseDir -Force
                }
                $cfgObj = @{ Endpoints = $Endpoints; ProxyServer = $ProxyServer; BypassList = $BypassList }
                ($cfgObj | ConvertTo-Json -Depth 5) | Set-Content -LiteralPath $cfgPath -Encoding UTF8

                # Minimal self-contained probe executed as NT AUTHORITY\SYSTEM honoring WinHTTP proxy + bypass list
                $probeCode = @"
`$ErrorActionPreference = 'Continue'
function Resolve-ProbeProxy {
    param([string]`$Url, [string]`$ProxyServer, [string]`$BypassList)
    if ([string]::IsNullOrEmpty(`$ProxyServer)) { return '' }
    `$uri = New-Object System.Uri(`$Url)
    if (-not [string]::IsNullOrEmpty(`$BypassList)) {
        `$hn = `$uri.Host.ToLowerInvariant()
        foreach (`$rawEntry in (`$BypassList -split '[;,\s]+')) {
            `$e = `$rawEntry.Trim().ToLowerInvariant()
            if ([string]::IsNullOrEmpty(`$e)) { continue }
            if (`$e -eq '<local>' -and (`$hn -notmatch '\.')) { return '' }
            if (`$e -eq '*') { return '' }
            `$eh = (`$e -replace '^https?://', '') -replace ':\d+$', ''
            `$wc = '^' + [regex]::Escape(`$eh).Replace('\*', '.*') + '$'
            if (`$hn -match `$wc) { return '' }
            if (`$eh.StartsWith('.') -and `$hn.EndsWith(`$eh)) { return '' }
        }
    }
    `$sel = `$ProxyServer.Trim()
    if (`$sel -match '=') {
        `$m = @{}
        foreach (`$pt in (`$sel -split ';')) {
            if (`$pt -match '^\s*([^=]+)=(.+)$') { `$m[`$Matches[1].Trim().ToLowerInvariant()] = `$Matches[2].Trim() }
        }
        `$sc = `$uri.Scheme.ToLowerInvariant()
        if (`$m.ContainsKey(`$sc)) { `$sel = `$m[`$sc] } elseif (`$m.ContainsKey('http')) { `$sel = `$m['http'] } else { return '' }
    }
    if (`$sel -notmatch '^[a-zA-Z][a-zA-Z0-9+\-.]*://') { `$sel = 'http://' + `$sel }
    return `$sel
}
`$cfg = Get-Content -LiteralPath '$cfgPath' -Raw -Encoding UTF8 | ConvertFrom-Json
`$results = @()
foreach (`$ep in `$cfg.Endpoints) {
    `$status = 'Pass'
    `$httpCode = 0
    `$rangeSupported = `$null
    `$err = ''
    `$proxyAuth = `$false
    `$sw = [System.Diagnostics.Stopwatch]::StartNew()
    try {
        `$req = [System.Net.HttpWebRequest]::Create(`$ep.Url)
        `$req.Method = if (`$ep.CheckRange) { 'GET' } else { 'HEAD' }
        if (`$ep.CheckRange) { `$req.AddRange(0, 1023) }
        `$req.Timeout = 10000
        `$effProxy = Resolve-ProbeProxy -Url `$ep.Url -ProxyServer ([string]`$cfg.ProxyServer) -BypassList ([string]`$cfg.BypassList)
        if (-not [string]::IsNullOrEmpty(`$effProxy)) {
            `$req.Proxy = New-Object System.Net.WebProxy(`$effProxy)
        } else {
            `$req.Proxy = [System.Net.WebRequest]::GetSystemWebProxy()
        }
        `$resp = `$req.GetResponse()
        `$httpCode = [int]`$resp.StatusCode
        if (`$ep.CheckRange) {
            if (`$httpCode -eq 206) { `$rangeSupported = `$true }
            elseif (`$httpCode -eq 200) { `$rangeSupported = `$false; `$status = 'Fail' }
        }
        `$resp.Close()
    } catch [System.Net.WebException] {
        if (`$_.Exception.Response) {
            `$httpCode = [int]`$_.Exception.Response.StatusCode
            if (`$httpCode -eq 407) { `$proxyAuth = `$true; `$status = 'Critical' }
            elseif (`$httpCode -ge 500 -or `$httpCode -eq 403) { `$status = 'Fail' }
        } else {
            `$status = 'Critical'
        }
        `$err = `$_.Exception.Message
    } catch {
        `$status = 'Critical'
        `$err = `$_.Exception.Message
    }
    `$sw.Stop()
    `$results += [PSCustomObject]@{
        Endpoint = `$ep.Name
        Url = `$ep.Url
        Purpose = `$ep.Purpose
        HttpStatus = `$httpCode
        RangeSupported = `$rangeSupported
        ProxyAuthRequired = `$proxyAuth
        Status = `$status
        LatencyMs = [int]`$sw.ElapsedMilliseconds
        ErrorDetail = `$err
        Identity = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
    }
}
(`$results | ConvertTo-Json -Depth 4) | Set-Content -LiteralPath '$outPath' -Encoding UTF8
"@
                $probeCode | Set-Content -LiteralPath $payloadPath -Encoding UTF8
                $create = Invoke-WUTProcessWithTimeout -FilePath 'schtasks.exe' -Arguments "/Create /TN `"$taskName`" /SC ONCE /ST 00:00 /RU SYSTEM /RL HIGHEST /TR `"powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File \`"$payloadPath\`"`" /F" -TimeoutSeconds 15
                if ($create.ExitCode -ne 0) {
                    throw "Failed to create temporary SYSTEM scheduled task: $($create.StdErr)"
                }
                $run = Invoke-WUTProcessWithTimeout -FilePath 'schtasks.exe' -Arguments "/Run /TN `"$taskName`"" -TimeoutSeconds 15
                if ($run.ExitCode -ne 0) {
                    throw "Failed to trigger temporary SYSTEM scheduled task: $($run.StdErr)"
                }
                $waited = 0
                while ($waited -lt $TimeoutSeconds -and -not (Test-Path -LiteralPath $outPath)) {
                    Start-Sleep -Seconds 2
                    $waited += 2
                }
                if (-not (Test-Path -LiteralPath $outPath)) {
                    throw "SYSTEM probe timed out after ${TimeoutSeconds}s"
                }
                $json = Get-Content -LiteralPath $outPath -Raw -Encoding UTF8 | ConvertFrom-Json
                return @($json)
            } finally {
                try { $null = Invoke-WUTProcessWithTimeout -FilePath 'schtasks.exe' -Arguments "/Delete /TN `"$taskName`" /F" -TimeoutSeconds 10 } catch {}
                Remove-Item -LiteralPath $payloadPath, $outPath, $cfgPath -Force -ErrorAction SilentlyContinue
            }
        }

        GetSystemIPs = {
            if (-not $isWin) { return @() }
            try {
                $addrs = [System.Net.Dns]::GetHostAddresses([System.Net.Dns]::GetHostName())
                return @($addrs | ForEach-Object { $_.IPAddressToString })
            } catch {
                return @()
            }
        }

        GetTrustedRootCAs = {
            if (-not $isWin) { return @() }
            try {
                $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
                $store.Open('ReadOnly')
                $certs = @($store.Certificates | ForEach-Object {
                    [PSCustomObject]@{ Subject = [string]$_.Subject; Thumbprint = [string]$_.Thumbprint; NotAfter = $_.NotAfter }
                })
                $store.Close()
                return $certs
            } catch {
                return @()
            }
        }

        CopyOrBackupItem = {
            param([string]$Source, [string]$Destination)
            Copy-Item -LiteralPath $Source -Destination $Destination -Recurse -Force -ErrorAction Stop
        }

        SetRegistryValue = {
            param([string]$Path, [string]$Name, [object]$Value, [string]$Type = 'DWord')
            if (-not (Test-Path -LiteralPath $Path)) {
                $null = New-Item -Path $Path -Force -ErrorAction Stop
            }
            Set-ItemProperty -LiteralPath $Path -Name $Name -Value $Value -Type $Type -ErrorAction Stop
        }

        RestartOrStartService = {
            param([string]$Name, [string]$StartupType = '')
            if (-not [string]::IsNullOrEmpty($StartupType)) {
                Set-Service -Name $Name -StartupType $StartupType -ErrorAction Stop
            }
            $svc = Get-Service -Name $Name -ErrorAction Stop
            if ($svc.Status -ne 'Running') {
                Start-Service -Name $Name -ErrorAction Stop
            } else {
                Restart-Service -Name $Name -Force -ErrorAction Stop
            }
        }

        ClearBitsJobs = {
            if (-not $isWin) { return 0 }
            $count = 0
            try {
                if (Get-Command Get-BitsTransfer -ErrorAction SilentlyContinue) {
                    $stuck = @(Get-BitsTransfer -AllUsers -ErrorAction SilentlyContinue | Where-Object { $_.JobState -in @('Error', 'TransientError') })
                    $count = $stuck.Count
                    foreach ($j in $stuck) { Remove-BitsTransfer -BitsJob $j -ErrorAction SilentlyContinue }
                }
            } catch {}
            return $count
        }

        RenamePath = {
            param([string]$Path, [string]$NewName)
            Rename-Item -LiteralPath $Path -NewName $NewName -Force -ErrorAction Stop
        }
    }
    $bound = @{}
    foreach ($k in $rawDefault.Keys) {
        $bound[$k] = $rawDefault[$k].GetNewClosure()
    }
    return $bound
}
