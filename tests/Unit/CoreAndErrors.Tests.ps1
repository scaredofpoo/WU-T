# Unit Tests: Error Catalog, Normalization, Credential Scrubbing, Redaction, Binary WinHttpSettings

$cat = Get-WUTErrorCatalog
Assert-True ($cat.Count -ge 85) "Error catalog has 85+ entries (actual: $($cat.Count))"

# Signed int32 negative decimal normalization (-2145107941 == 0x8024401b)
$r407Signed = Resolve-WUTErrorCode -Code '-2145107941'
Assert-Equal $r407Signed.Code '0x8024401b' 'Signed int32 -2145107941 normalizes to 0x8024401b'
Assert-True $r407Signed.Known '0x8024401b is recognized'
Assert-Equal $r407Signed.Symbol 'WU_E_PT_HTTP_STATUS_PROXY_AUTH_REQ' '0x8024401b maps to HTTP 407 symbol'

# Uppercase hex without 0x
$rMitm = Resolve-WUTErrorCode -Code '80072F0D'
Assert-Equal $rMitm.Code '0x80072f0d' 'Hex without 0x normalizes properly'
Assert-True $rMitm.Known '0x80072f0d is known'

# Unknown HRESULT
$rUnk = Resolve-WUTErrorCode -Code '0x89abcdef'
Assert-True (-not $rUnk.Known) 'Unknown HRESULT marked Known=false'

# Extract HRESULTs from mixed log text
$extracted = Extract-WUTErrorCodesFromText -Text 'Error 0x800f081f occurred, then 0X8024401B and duplicate 0x800f081f'
Assert-Equal $extracted.Count 2 'Extracts 2 unique HRESULTs from text'
Assert-True ($extracted -contains '0x800f081f') 'Extracted contains 0x800f081f'
Assert-True ($extracted -contains '0x8024401b') 'Extracted contains 0x8024401b'

# Proxy credential sanitization (ALWAYS active, even without -Redact)
$cleanUrl = Invoke-WUTSanitizeProxyUrl -Value 'http://alice:S3cr3t!@proxy.corp:8080'
Assert-NotContains $cleanUrl 'S3cr3t' 'Strips password from proxy URL'
Assert-Contains $cleanUrl '<redacted>@proxy.corp:8080' 'Replaces credentials with <redacted>'

$cleanHeader = Invoke-WUTSanitizeProxyUrl -Value 'Proxy-Authorization: Basic dXNlcjpwYXNz'
Assert-NotContains $cleanHeader 'dXNlcjpwYXNz' 'Strips Proxy-Authorization header token'

# Binary WinHttpSettings parsing (DIRECT, PROXY+bypass, PAC, WPAD)
$bDirect = New-WUTMockWinHttpBytes -Flags 0x01
$pDirect = Parse-WUTWinHttpSettingsBinary -Bytes $bDirect
Assert-True $pDirect.Parsed 'Parsed DIRECT WinHttpSettings'
Assert-Equal $pDirect.AccessType 'DIRECT' 'DIRECT access type detected'

$bProxy = New-WUTMockWinHttpBytes -Flags 0x03 -ProxyServer 'proxy.corp.local:8080' -BypassList '<local>;wsus01.corp.local'
$pProxy = Parse-WUTWinHttpSettingsBinary -Bytes $bProxy
Assert-True $pProxy.Parsed 'Parsed PROXY WinHttpSettings'
Assert-Equal $pProxy.AccessType 'PROXY' 'PROXY access type detected'
Assert-Equal $pProxy.ProxyServer 'proxy.corp.local:8080' 'Proxy server decoded correctly'
Assert-Equal $pProxy.BypassList '<local>;wsus01.corp.local' 'Bypass list decoded correctly'

$bPac = New-WUTMockWinHttpBytes -Flags 0x05 -AutoConfig 'http://pac.corp.local/proxy.pac'
$pPac = Parse-WUTWinHttpSettingsBinary -Bytes $bPac
Assert-Equal $pPac.AccessType 'PAC' 'PAC access type detected'
Assert-Equal $pPac.AutoConfig 'http://pac.corp.local/proxy.pac' 'PAC URL decoded correctly'

$bWpad = New-WUTMockWinHttpBytes -Flags 0x09
$pWpad = Parse-WUTWinHttpSettingsBinary -Bytes $bWpad
Assert-Equal $pWpad.AccessType 'WPAD' 'WPAD access type detected'
Assert-True $pWpad.AutoDetect 'AutoDetect flag is true'

# Bypass evaluation helper
Assert-Equal (Resolve-WUTProxyForUrl -Url 'http://wsus01.corp.local:8530/' -ProxyServer 'proxy:8080' -BypassList '<local>;wsus01.corp.local') '' 'WSUS host matches bypass list'
Assert-Equal (Resolve-WUTProxyForUrl -Url 'https://fe2.update.microsoft.com/' -ProxyServer 'proxy:8080' -BypassList '<local>;wsus01.corp.local') 'http://proxy:8080' 'MU host routed through proxy'

# SSL Inspection Vendor detection
$z = Test-WUTKnownSslInspectionIssuer -Issuer 'CN=Zscaler Intermediate Root CA'
Assert-True $z.IsInspection 'Zscaler detected as SSL inspection'
Assert-Equal $z.Vendor 'Zscaler' 'Vendor name matches Zscaler'
$ms = Test-WUTKnownSslInspectionIssuer -Issuer 'CN=Microsoft Azure TLS Issuing CA 01'
Assert-True (-not $ms.IsInspection) 'Microsoft CA is NOT flagged as SSL inspection'
$certCa = Test-WUTKnownSslInspectionIssuer -Issuer 'CN=Certainly Intermediate R1, O=Certainly, C=US'
Assert-True (-not $certCa.IsInspection) 'Certainly CA is NOT flagged as SSL inspection'

# Read-WUTHttpHeaderBlock reads full headers across chunk boundary
$hdrRaw = "HTTP/1.1 200 Connection established`r`nProxy-Agent: CorpProxy/2.0`r`nX-Test: OK`r`n`r`nBODYDATA"
$hdrBytes = [System.Text.Encoding]::ASCII.GetBytes($hdrRaw)
$hdrStream = New-Object System.IO.MemoryStream(,$hdrBytes)
try {
    $parsedHdr = Read-WUTHttpHeaderBlock -Stream $hdrStream -MaxBytes 16384
    Assert-Contains $parsedHdr 'HTTP/1.1 200 Connection established' 'Read-WUTHttpHeaderBlock returns status line'
    Assert-Contains $parsedHdr 'X-Test: OK' 'Read-WUTHttpHeaderBlock returns final header line'
    Assert-NotContains $parsedHdr 'BODYDATA' 'Read-WUTHttpHeaderBlock stops cleanly at CRLFCRLF'
} finally {
    $hdrStream.Dispose()
}

# Verify ToolVersion bumped to 1.1.1
$ctxVer = New-WUTContext -Options @{ ConsoleOnly = $true } -Providers (New-WUTMockScenarioProviders -Scenario 'HealthyMU2022')
Assert-Equal $ctxVer.ToolVersion '1.1.1' 'ToolVersion is 1.1.1'

# Verify -Redact preserves Windows/registry paths & NT AUTHORITY\SYSTEM while masking DOMAIN\user
$ctxRed = New-WUTContext -Options @{ ConsoleOnly = $true; Redact = $true } -Providers (New-WUTMockScenarioProviders -Scenario 'HealthyMU2022')
$redSample = Invoke-WUTRedactText -Context $ctxRed -Text 'Path C:\Windows\System32\catroot2 | Store LocalMachine\Root | Flag CBS\RebootPending | Builtin NT AUTHORITY\SYSTEM | User FABRIKAM\jdoe'
Assert-Contains $redSample 'C:\Windows\System32\catroot2' '-Redact preserves Windows file paths'
Assert-Contains $redSample 'LocalMachine\Root' '-Redact preserves LocalMachine\Root store path'
Assert-Contains $redSample 'CBS\RebootPending' '-Redact preserves CBS\RebootPending flag'
Assert-Contains $redSample 'NT AUTHORITY\SYSTEM' '-Redact preserves NT AUTHORITY\SYSTEM'
Assert-NotContains $redSample 'FABRIKAM\jdoe' '-Redact masks real DOMAIN\user credentials'
Assert-Contains $redSample '<DOMAIN>\<user>' '-Redact replaces DOMAIN\user with placeholder'
