# WU-T Windows Update Error Code Catalog & Normalizer (90+ entries)

function ConvertTo-WUTCanonicalErrorCode {
    param([Parameter(Mandatory = $true)][string]$Code)

    $trimmed = $Code.Trim()
    if ([string]::IsNullOrEmpty($trimmed)) { return '' }

    # Signed or unsigned decimal integer (e.g. -2145107941 or 2149859355)
    if ($trimmed -match '^-?\d+$') {
        try {
            $val = [int64]$trimmed
            if ($val -lt 0) {
                $uval = [BitConverter]::ToUInt32([BitConverter]::GetBytes([int32]$val), 0)
            } else {
                $uval = [uint32]($val -band 0xFFFFFFFFL)
            }
            return ('0x{0:x8}' -f $uval)
        } catch {
            return $trimmed.ToLowerInvariant()
        }
    }

    # Hex string with or without 0x prefix
    if ($trimmed -match '^(?i)(?:0x)?([0-9a-f]{7,8})$') {
        return ('0x' + $Matches[1].ToLowerInvariant().PadLeft(8, '0'))
    }

    return $trimmed.ToLowerInvariant()
}

function Get-WUTErrorCatalog {
    if ($null -ne $script:WUTErrorCatalogCache) {
        return $script:WUTErrorCatalogCache
    }

    $entries = @{
        # --- Proxy / WinHTTP / HTTP / TLS ---
        '0x8024401b' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_PROXY_AUTH_REQ'; Category = 'Proxy/Auth'; Severity = 'Critical'; Description = 'HTTP 407 Proxy Authentication Required. The corporate proxy requires authentication and NT AUTHORITY\SYSTEM cannot authenticate.' }
        '0x80244016' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_DENIED'; Category = 'Proxy/Auth'; Severity = 'High'; Description = 'HTTP 401 Unauthorized from update server or proxy.' }
        '0x80244017' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_FORBIDDEN'; Category = 'Proxy/Firewall'; Severity = 'High'; Description = 'HTTP 403 Forbidden. Proxy, firewall, or WSUS ACL is blocking access.' }
        '0x80244018' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_NOT_FOUND'; Category = 'WSUS/HTTP'; Severity = 'High'; Description = 'HTTP 404 Not Found. Target endpoint or WSUS virtual directory was not found.' }
        '0x80244019' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_BAD_METHOD'; Category = 'Proxy/HTTP'; Severity = 'Medium'; Description = 'HTTP 405 Method Not Allowed. Proxy or server blocked the HTTP verb.' }
        '0x8024401a' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_CONFLICT'; Category = 'WSUS/HTTP'; Severity = 'Medium'; Description = 'HTTP 409 Conflict from update server.' }
        '0x8024401c' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_REQUEST_TIMEOUT'; Category = 'Proxy/Network'; Severity = 'High'; Description = 'HTTP 408 Request Timeout communicating through proxy or firewall.' }
        '0x8024401d' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_GONE'; Category = 'WSUS/HTTP'; Severity = 'Medium'; Description = 'HTTP 410 Gone. Requested update metadata resource is no longer available.' }
        '0x8024401e' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_SERVER_ERROR'; Category = 'WSUS/HTTP'; Severity = 'High'; Description = 'HTTP 500 Internal Server Error on WSUS or upstream server.' }
        '0x8024401f' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_NOT_SUPPORTED'; Category = 'WSUS/HTTP'; Severity = 'High'; Description = 'HTTP 501 / WSUS server error. Often indicates WSUS IIS app pool failure or SOAP issue.' }
        '0x80244020' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_BAD_GATEWAY'; Category = 'Proxy/Network'; Severity = 'High'; Description = 'HTTP 502 Bad Gateway returned by corporate proxy or reverse proxy.' }
        '0x80244021' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_SERVICE_UNAVAIL'; Category = 'Proxy/WSUS'; Severity = 'High'; Description = 'HTTP 503 Service Unavailable. Proxy overload or WSUS IIS pool stopped.' }
        '0x80244022' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_GATEWAY_TIMEOUT'; Category = 'Proxy/Network'; Severity = 'High'; Description = 'HTTP 504 Gateway Timeout waiting for upstream Microsoft/WSUS server.' }
        '0x80244023' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_VERSION_NOT_SUP'; Category = 'Proxy/HTTP'; Severity = 'Medium'; Description = 'HTTP 505 HTTP Version Not Supported by proxy.' }
        '0x8024402c' = @{ Symbol = 'WU_E_PT_WINHTTP_NAME_NOT_RESOLVED'; Category = 'DNS/Proxy'; Severity = 'Critical'; Description = 'DNS resolution failed for proxy host, WSUS server, or Microsoft Update endpoint.' }
        '0x8024402f' = @{ Symbol = 'WU_E_PT_ECP_SUCCEEDED_WITH_ERRORS'; Category = 'Proxy/TLS'; Severity = 'High'; Description = 'External cab file processing or HTTPS/proxy interruption prevented update metadata parsing.' }
        '0x8024402b' = @{ Symbol = 'WU_E_PT_HTTP_STATUS_BAD_REQUEST'; Category = 'Proxy/HTTP'; Severity = 'Medium'; Description = 'HTTP 400 Bad Request. Check proxy header rewriting or WSUS configuration.' }
        '0x8024402d' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_INITIALIZE'; Category = 'Proxy/WSUS'; Severity = 'High'; Description = 'SOAP client failed to initialize, often due to malformed proxy or WSUS URL.' }
        '0x8024400e' = @{ Symbol = 'WU_E_PT_SOAP_SERVER'; Category = 'WSUS/SOAP'; Severity = 'High'; Description = 'WSUS server experienced a SOAP processing error.' }
        '0x8024400d' = @{ Symbol = 'WU_E_PT_SOAP_CLIENT'; Category = 'WSUS/SOAP'; Severity = 'High'; Description = 'SOAP client error communicating with WSUS.' }
        '0x80244011' = @{ Symbol = 'WU_E_PT_SUS_SERVER_NOT_SET'; Category = 'WSUS/Policy'; Severity = 'High'; Description = 'UseWUServer is enabled but WUServer URL is empty.' }
        '0x80244012' = @{ Symbol = 'WU_E_PT_CONFIG_FAILED'; Category = 'Proxy/WSUS'; Severity = 'High'; Description = 'Windows Update failed to read server/proxy configuration.' }
        '0x80244015' = @{ Symbol = 'WU_E_PT_REFRESH_CACHE_REQUIRED'; Category = 'WSUS/Sync'; Severity = 'Medium'; Description = 'Cookie or authorization cache expired on WSUS.' }
        '0x80244004' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_CONNECT'; Category = 'Proxy/WSUS'; Severity = 'High'; Description = 'Unable to connect to update server (WSUS or MU) via SOAP.' }
        '0x80244005' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_SEND'; Category = 'Proxy/Network'; Severity = 'High'; Description = 'Failed to send SOAP request to update server.' }
        '0x80244007' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_SOAPFAULT'; Category = 'WSUS/SOAP'; Severity = 'High'; Description = 'WSUS returned a SOAP fault during sync/scan.' }
        '0x80244008' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_PARSEFAULT'; Category = 'WSUS/SOAP'; Severity = 'High'; Description = 'Unable to parse SOAP fault (check proxy HTML block page).' }
        '0x8024400a' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_PARSE'; Category = 'Proxy/WSUS'; Severity = 'High'; Description = 'Unable to parse server SOAP response — often a proxy/captive portal returned HTML instead of XML.' }
        '0x80244010' = @{ Symbol = 'WU_E_PT_EXCEEDED_MAX_SERVER_TRIPS'; Category = 'WSUS/Sync'; Severity = 'High'; Description = 'Exceeded maximum round trips to WSUS; commonly caused by unapproved/large WSUS metadata.' }
        '0x80072ee2' = @{ Symbol = 'ERROR_WINHTTP_TIMEOUT'; Category = 'Proxy/Network'; Severity = 'Critical'; Description = 'WinHTTP request timed out. Firewall or proxy dropped packets or upstream hung.' }
        '0x80072ee7' = @{ Symbol = 'ERROR_WINHTTP_NAME_NOT_RESOLVED'; Category = 'DNS/Proxy'; Severity = 'Critical'; Description = 'WinHTTP could not resolve the server or proxy DNS name.' }
        '0x80072efd' = @{ Symbol = 'ERROR_WINHTTP_CANNOT_CONNECT'; Category = 'Proxy/Network'; Severity = 'Critical'; Description = 'WinHTTP cannot establish TCP connection to proxy, firewall, or WSUS port.' }
        '0x80072efe' = @{ Symbol = 'ERROR_WINHTTP_CONNECTION_ERROR'; Category = 'Proxy/TLS'; Severity = 'Critical'; Description = 'Connection reset/aborted mid-stream. Typical of SSL inspection, IPS/IDS reset, or proxy idle drop.' }
        '0x80072f7d' = @{ Symbol = 'ERROR_WINHTTP_SECURE_FAILURE'; Category = 'TLS/SSL'; Severity = 'Critical'; Description = 'WinHTTP TLS/SSL secure channel failure. Common on Server 2012 R2/2016 without TLS 1.2 or with MITM proxy.' }
        '0x80072f8f' = @{ Symbol = 'ERROR_WINHTTP_SECURE_CERT_DATE_INVALID'; Category = 'TLS/Clock'; Severity = 'Critical'; Description = 'Server TLS certificate expired/not yet valid, or server system clock is skewed.' }
        '0x80072f05' = @{ Symbol = 'ERROR_WINHTTP_SECURE_CERT_DATE_INVALID_ALT'; Category = 'TLS/Clock'; Severity = 'Critical'; Description = 'TLS certificate date validation failed (check system clock and cert expiry).' }
        '0x80072f06' = @{ Symbol = 'ERROR_WINHTTP_SECURE_CERT_CN_INVALID'; Category = 'TLS/SSL'; Severity = 'Critical'; Description = 'TLS certificate hostname/CN mismatch (possible wrong WSUS cert or SSL proxy block page).' }
        '0x80072f0d' = @{ Symbol = 'ERROR_WINHTTP_SECURE_INVALID_CA'; Category = 'TLS/MITM'; Severity = 'Critical'; Description = 'Untrusted Root CA on TLS certificate. Strong indicator of corporate SSL-inspection MITM proxy CA missing from LocalMachine\Root.' }
        '0x80072f19' = @{ Symbol = 'ERROR_WINHTTP_SECURE_CERT_REV_FAILED'; Category = 'CRL/OCSP'; Severity = 'High'; Description = 'Certificate revocation check (CRL/OCSP) failed. Proxy or firewall likely blocks crl.microsoft.com / ocsp.digicert.com.' }
        '0x80072f17' = @{ Symbol = 'ERROR_WINHTTP_SECURE_CERT_WRONG_USAGE'; Category = 'TLS/SSL'; Severity = 'High'; Description = 'Certificate EKU/usage invalid for TLS server authentication.' }
        '0x80072f76' = @{ Symbol = 'ERROR_WINHTTP_HEADER_NOT_FOUND'; Category = 'Proxy/HTTP'; Severity = 'Medium'; Description = 'Expected HTTP header missing (proxy may be stripping headers).' }
        '0x80072f78' = @{ Symbol = 'ERROR_WINHTTP_INVALID_SERVER_RESPONSE'; Category = 'Proxy/HTTP'; Severity = 'High'; Description = 'Malformed HTTP response returned by proxy, firewall, or server.' }
        '0x80072f8e' = @{ Symbol = 'ERROR_WINHTTP_SECURE_INVALID_CERT'; Category = 'TLS/MITM'; Severity = 'Critical'; Description = 'Invalid TLS certificate presented by endpoint or inspecting proxy.' }
        '0x80072f9a' = @{ Symbol = 'ERROR_WINHTTP_AUTODETECTION_FAILED'; Category = 'Proxy/WPAD'; Severity = 'High'; Description = 'WinHTTP WPAD auto-detection failed to locate a valid proxy script.' }
        '0x80072f94' = @{ Symbol = 'ERROR_WINHTTP_AUTO_PROXY_SERVICE_ERROR'; Category = 'Proxy/PAC'; Severity = 'High'; Description = 'WinHTTP Auto-Proxy service (WinHttpAutoProxySvc) failed downloading or executing PAC file.' }
        '0x80072f92' = @{ Symbol = 'ERROR_WINHTTP_UNABLE_TO_DOWNLOAD_SCRIPT'; Category = 'Proxy/PAC'; Severity = 'High'; Description = 'WinHTTP failed to download the configured PAC auto-config script.' }
        '0x80072f91' = @{ Symbol = 'ERROR_WINHTTP_BAD_AUTO_PROXY_SCRIPT'; Category = 'Proxy/PAC'; Severity = 'High'; Description = 'PAC script contains syntax or runtime errors.' }
        '0x80072f89' = @{ Symbol = 'ERROR_WINHTTP_SECURE_CHANNEL_ERROR'; Category = 'TLS/SSL'; Severity = 'Critical'; Description = 'Schannel TLS handshake failed (cipher suite or TLS 1.2 mismatch).' }
        '0x80240438' = @{ Symbol = 'WU_E_HTTP_NO_RESPONSE'; Category = 'Proxy/Network'; Severity = 'High'; Description = 'No HTTP response received from update endpoint (proxy/firewall blocked).' }
        '0x80240439' = @{ Symbol = 'WU_E_PT_UNEXPECTED_DATA'; Category = 'Proxy/WSUS'; Severity = 'High'; Description = 'Unexpected response format from endpoint (check proxy block page or Dual-Scan).' }
        '0x80244001' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_INITIALIZE_ALT'; Category = 'Proxy/WSUS'; Severity = 'High'; Description = 'Internal SOAP client setup failure.' }
        '0x80244002' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_OUTOFMEMORY'; Category = 'WSUS/SOAP'; Severity = 'High'; Description = 'SOAP client ran out of memory parsing WSUS response.' }
        '0x80244003' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_GENERATE'; Category = 'WSUS/SOAP'; Severity = 'Medium'; Description = 'Failed to generate SOAP request payload.' }
        '0x80244006' = @{ Symbol = 'WU_E_PT_SOAPCLIENT_RECV'; Category = 'Proxy/Network'; Severity = 'High'; Description = 'Failed receiving SOAP response (dropped by proxy/firewall).' }
        '0x8024400f' = @{ Symbol = 'WU_E_PT_WMI_ERROR'; Category = 'System/WMI'; Severity = 'High'; Description = 'WMI error during update client protocol execution.' }
        '0x8024402f_alt' = @{ Symbol = 'WU_E_PT_ECP_NOTE'; Category = 'Proxy/TLS'; Severity = 'High'; Description = 'External cab error.' }

        # --- Policy / WSUS / Update Agent ---
        '0x8024002e' = @{ Symbol = 'WU_E_WU_DISABLED'; Category = 'Policy'; Severity = 'Critical'; Description = 'Access to Windows Update is disabled by Group Policy (DisableWindowsUpdateAccess).' }
        '0x8024001e' = @{ Symbol = 'WU_E_SERVICE_STOP'; Category = 'Services'; Severity = 'High'; Description = 'Windows Update operation canceled because the service stopped.' }
        '0x8024001f' = @{ Symbol = 'WU_E_NO_CONNECTION'; Category = 'Network'; Severity = 'High'; Description = 'No network connection available for Windows Update.' }
        '0x80240022' = @{ Symbol = 'WU_E_ALL_UPDATES_FAILED'; Category = 'Install'; Severity = 'High'; Description = 'All attempted updates failed to install.' }
        '0x80240024' = @{ Symbol = 'WU_E_NO_UPDATE'; Category = 'Policy/WSUS'; Severity = 'Low'; Description = 'There are no updates available for this server.' }
        '0x80240034' = @{ Symbol = 'WU_E_DOWNLOAD_FAILED'; Category = 'Download/Proxy'; Severity = 'High'; Description = 'Update failed to download (check proxy, CDN Range headers, and BITS).' }
        '0x80240035' = @{ Symbol = 'WU_E_UPDATE_NOT_PROCESSED'; Category = 'Install'; Severity = 'Medium'; Description = 'Update was not processed (possible prerequisite or reboot pending).' }
        '0x80240042' = @{ Symbol = 'WU_E_UNKNOWN_SERVICE'; Category = 'Policy/WSUS'; Severity = 'Medium'; Description = 'Requested update service manager ID is not registered.' }
        '0x8024500c' = @{ Symbol = 'WU_E_REDIRECTOR_CONNECT_POLICY'; Category = 'Policy/DualScan'; Severity = 'High'; Description = 'Connections to Windows Update internet locations are blocked by policy (DoNotConnectToWindowsUpdateInternetLocations).' }
        '0x8024500b' = @{ Symbol = 'WU_E_REDIRECTOR_ID_SMALLER'; Category = 'Proxy/MU'; Severity = 'Medium'; Description = 'Redirector CAB version rollback detected (check stale proxy cache).' }
        '0x8024502d' = @{ Symbol = 'WU_E_PT_SAME_REDIR_ID'; Category = 'Proxy/MU'; Severity = 'Medium'; Description = 'Redirector ID mismatch; proxy may be serving stale cached SLS/redirector metadata.' }
        '0x8024502e' = @{ Symbol = 'WU_E_PT_NO_MANAGED_RECOVER'; Category = 'WSUS/Policy'; Severity = 'High'; Description = 'Managed update policy prevents failover to Microsoft Update.' }

        # --- BITS / Download / Signature / Crypto ---
        '0x80200010' = @{ Symbol = 'BG_E_CONNECTION_CLOSED'; Category = 'BITS/Proxy'; Severity = 'High'; Description = 'BITS connection closed unexpectedly by proxy or server during download.' }
        '0x80200011' = @{ Symbol = 'BG_E_MISSING_FILE_SIZE'; Category = 'BITS/Proxy'; Severity = 'High'; Description = 'BITS could not determine Content-Length header (proxy stripping headers).' }
        '0x80200013' = @{ Symbol = 'BG_E_HTTP_ERROR_501_RANGE'; Category = 'BITS/Proxy'; Severity = 'Critical'; Description = 'BITS failed because HTTP server/proxy does not support Range (byte-range / 206 Partial Content) requests.' }
        '0x80200014' = @{ Symbol = 'BG_E_INSUFFICIENT_HTTP_SUPPORT'; Category = 'BITS/Proxy'; Severity = 'Critical'; Description = 'Proxy or web server lacks HTTP/1.1 Range/HEAD support required by BITS.' }
        '0x80200053' = @{ Symbol = 'BG_E_TOO_MANY_FILES_IN_JOB'; Category = 'BITS'; Severity = 'Medium'; Description = 'BITS transfer job exceeded file count limit.' }
        '0x80200056' = @{ Symbol = 'BG_E_HTTP_ERROR_407'; Category = 'Proxy/Auth'; Severity = 'Critical'; Description = 'BITS job paused on HTTP 407 Proxy Authentication Required.' }
        '0x80200059' = @{ Symbol = 'BG_E_NETWORK_DISCONNECTED'; Category = 'BITS/Network'; Severity = 'High'; Description = 'BITS paused due to disconnected network or unreachable proxy.' }
        '0x800b0100' = @{ Symbol = 'TRUST_E_NOSIGNATURE'; Category = 'Crypto/SHA2'; Severity = 'Critical'; Description = 'No signature present or SHA-2 signing support missing (common on Server 2012 R2 without KB4474419/KB4490628).' }
        '0x800b0101' = @{ Symbol = 'CERT_E_EXPIRED'; Category = 'TLS/Clock'; Severity = 'Critical'; Description = 'Certificate expired or system clock is ahead/behind.' }
        '0x800b0109' = @{ Symbol = 'CERT_E_UNTRUSTEDROOT'; Category = 'TLS/MITM'; Severity = 'Critical'; Description = 'Certificate chain terminated in an untrusted Root CA (check SSL inspection CA or Root CA updates).' }
        '0x80096004' = @{ Symbol = 'TRUST_E_CERT_SIGNATURE'; Category = 'Crypto/Proxy'; Severity = 'Critical'; Description = 'Signature verification failed. Corrupted download, proxy tampering, or catroot2 corruption.' }
        '0x80092013' = @{ Symbol = 'CRYPT_E_REVOCATION_OFFLINE'; Category = 'CRL/OCSP'; Severity = 'High'; Description = 'Revocation server offline. Corporate proxy/firewall may block CRL/OCSP endpoints.' }
        '0x80246002' = @{ Symbol = 'WU_E_DM_INCORRECTFILEHASH'; Category = 'Download/Proxy'; Severity = 'High'; Description = 'Downloaded update file hash mismatch (corrupted by proxy caching, antivirus, or SoftwareDistribution).' }
        '0x80246007' = @{ Symbol = 'WU_E_DM_NOTDOWNLOADED'; Category = 'Download/BITS'; Severity = 'High'; Description = 'Update could not be installed because it has not been downloaded yet.' }
        '0x80246008' = @{ Symbol = 'WU_E_DM_FAILTOCONNECTTOBITS'; Category = 'BITS/Services'; Severity = 'High'; Description = 'Windows Update failed to connect to the BITS service.' }
        '0x8024600a' = @{ Symbol = 'WU_E_DM_DOWNLOADLOCATIONCHANGED'; Category = 'Download/Proxy'; Severity = 'Medium'; Description = 'Download location changed mid-transfer.' }
        '0x8024600e' = @{ Symbol = 'WU_E_DM_DOWNLOADLIMITEDBYUPDATESIZE'; Category = 'Download/Policy'; Severity = 'Medium'; Description = 'Download exceeded allowed policy size limit.' }
        '0x80248007' = @{ Symbol = 'WU_E_DS_NODATA'; Category = 'Cache/DataStore'; Severity = 'High'; Description = 'Data missing from SoftwareDistribution\DataStore.edb (cache reset recommended).' }
        '0x80248014' = @{ Symbol = 'WU_E_DS_UNKNOWNSERVICE'; Category = 'Cache/WSUS'; Severity = 'High'; Description = 'Data store cannot find the registered update service ID.' }
        '0x80248015' = @{ Symbol = 'WU_E_DS_SERVICEEXPIRED'; Category = 'Cache/WSUS'; Severity = 'Medium'; Description = 'Service registration expired in DataStore.edb.' }
        '0x8024800a' = @{ Symbol = 'WU_E_DS_UNKNOWNHANDLER'; Category = 'Cache/DataStore'; Severity = 'High'; Description = 'Update handler missing from SoftwareDistribution database.' }
        '0x8024800c' = @{ Symbol = 'WU_E_DS_LOCKTIMEOUTEXPIRED'; Category = 'Cache/DataStore'; Severity = 'High'; Description = 'Timed out locking SoftwareDistribution\DataStore.edb.' }

        # --- Servicing / CBS / DISM / Disk / WinRE / Install ---
        '0x800f0922' = @{ Symbol = 'CBS_E_INSTALLERS_FAILED'; Category = 'Servicing/WinRE'; Severity = 'Critical'; Description = 'CBS installer failed — frequently caused by low WinRE/System Reserved partition space, pending reboot, or .NET/.NET Core failure.' }
        '0x800f081f' = @{ Symbol = 'CBS_E_SOURCE_MISSING'; Category = 'Servicing/CBS'; Severity = 'Critical'; Description = 'CBS could not find required source payload/manifests in WinSxS component store.' }
        '0x800f0831' = @{ Symbol = 'CBS_E_STORE_CORRUPTION'; Category = 'Servicing/CBS'; Severity = 'Critical'; Description = 'Component store corruption detected; a required previous update manifest is missing.' }
        '0x800f0988' = @{ Symbol = 'CBS_E_INVALID_PACKAGE_STATE'; Category = 'Servicing/CBS'; Severity = 'Critical'; Description = 'Component store manifest/package corruption (often requires DISM RestoreHealth).' }
        '0x800f0984' = @{ Symbol = 'CBS_E_MISSING_FILE'; Category = 'Servicing/CBS'; Severity = 'High'; Description = 'Matched binary absent in component store.' }
        '0x800f0900' = @{ Symbol = 'CBS_E_XML_PARSER_FAILURE'; Category = 'Servicing/CBS'; Severity = 'High'; Description = 'Malformed XML manifest inside CBS/WinSxS.' }
        '0x800f0906' = @{ Symbol = 'CBS_E_DOWNLOAD_FAILURE'; Category = 'Servicing/Proxy'; Severity = 'High'; Description = 'CBS failed to download missing Features-on-Demand/repair source (check WSUS/proxy).' }
        '0x80070002' = @{ Symbol = 'ERROR_FILE_NOT_FOUND'; Category = 'Cache/Servicing'; Severity = 'High'; Description = 'Required update file missing (often corrupt SoftwareDistribution\Download or WinSxS).' }
        '0x80070003' = @{ Symbol = 'ERROR_PATH_NOT_FOUND'; Category = 'Cache/Servicing'; Severity = 'High'; Description = 'Required path missing during update staging/install.' }
        '0x80070005' = @{ Symbol = 'ERROR_ACCESS_DENIED'; Category = 'Permissions'; Severity = 'High'; Description = 'Access Denied (check ACLs, GPO, EDR/AV locks, or wuauserv/bits SDDL).' }
        '0x80070020' = @{ Symbol = 'ERROR_SHARING_VIOLATION'; Category = 'AV/Lock'; Severity = 'High'; Description = 'File locked by another process (commonly AV/EDR scanning SoftwareDistribution or pending reboot).' }
        '0x80070070' = @{ Symbol = 'ERROR_DISK_FULL'; Category = 'Storage'; Severity = 'Critical'; Description = 'Insufficient disk space on system drive or WinRE/System Reserved partition.' }
        '0x800700e8' = @{ Symbol = 'ERROR_NO_DATA'; Category = 'Servicing'; Severity = 'Medium'; Description = 'Pipe closed unexpectedly during servicing.' }
        '0x80070422' = @{ Symbol = 'ERROR_SERVICE_DISABLED'; Category = 'Services'; Severity = 'Critical'; Description = 'Required Windows Update service (wuauserv, bits, cryptsvc, or trustedinstaller) is disabled.' }
        '0x80070424' = @{ Symbol = 'ERROR_SERVICE_DOES_NOT_EXIST'; Category = 'Services'; Severity = 'Critical'; Description = 'Required Windows Update service definition is missing.' }
        '0x80070426' = @{ Symbol = 'ERROR_SERVICE_NOT_ACTIVE'; Category = 'Services'; Severity = 'High'; Description = 'Required service has not been started.' }
        '0x80070490' = @{ Symbol = 'ERROR_NOT_FOUND'; Category = 'Servicing/CBS'; Severity = 'High'; Description = 'Element not found in Component-Based Servicing (CBS) store.' }
        '0x800705b4' = @{ Symbol = 'ERROR_TIMEOUT'; Category = 'Servicing/Timeout'; Severity = 'High'; Description = 'Operation timed out waiting for servicing/TrustedInstaller or network.' }
        '0x80070643' = @{ Symbol = 'ERROR_INSTALL_FAILURE'; Category = 'Install/WinRE'; Severity = 'Critical'; Description = 'Fatal install error — famously triggered by KB5034439 WinRE partition <250MB free or .NET Framework installer failure.' }
        '0x800706ba' = @{ Symbol = 'RPC_S_SERVER_UNAVAILABLE'; Category = 'Services/RPC'; Severity = 'High'; Description = 'RPC server unavailable (TrustedInstaller or DcomLaunch/CryptSvc stopped).' }
        '0x80070bc9' = @{ Symbol = 'ERROR_FAIL_REBOOT_REQUIRED'; Category = 'Reboot'; Severity = 'High'; Description = 'A pending reboot is blocking further update operations.' }
        '0x80070bc2' = @{ Symbol = 'ERROR_SUCCESS_REBOOT_REQUIRED'; Category = 'Reboot'; Severity = 'Medium'; Description = 'Update installed successfully; reboot is required to complete.' }
        '0x80073701' = @{ Symbol = 'ERROR_SXS_ASSEMBLY_MISSING'; Category = 'Servicing/CBS'; Severity = 'Critical'; Description = 'Referenced side-by-side assembly missing from WinSxS.' }
        '0x80073712' = @{ Symbol = 'ERROR_SXS_COMPONENT_STORE_CORRUPT'; Category = 'Servicing/CBS'; Severity = 'Critical'; Description = 'Component store (WinSxS) has been corrupted; run DISM /RestoreHealth.' }
        '0x80071a90' = @{ Symbol = 'ERROR_TRANSACTION_SCOPE_CALLBACKS_NOT_SET'; Category = 'Servicing/TxF'; Severity = 'High'; Description = 'NTFS/TxR transaction error blocking CBS servicing.' }
        '0x8007000d' = @{ Symbol = 'ERROR_INVALID_DATA'; Category = 'Cache/Servicing'; Severity = 'High'; Description = 'Invalid or corrupt update metadata/package data.' }
        '0x8007000e' = @{ Symbol = 'E_OUTOFMEMORY'; Category = 'Resources'; Severity = 'High'; Description = 'Out of memory during update scan or install.' }
        '0x800704cf' = @{ Symbol = 'ERROR_NETWORK_UNREACHABLE'; Category = 'Network'; Severity = 'High'; Description = 'Network location cannot be reached.' }
        '0x800706d9' = @{ Symbol = 'EPT_S_NOT_REGISTERED'; Category = 'Firewall/RPC'; Severity = 'Medium'; Description = 'Windows Firewall (mpssvc) service may be stopped or endpoint mapper unavailable.' }
        '0x8007041d' = @{ Symbol = 'ERROR_SERVICE_REQUEST_TIMEOUT'; Category = 'Services'; Severity = 'High'; Description = 'Service did not respond to start/control request in a timely fashion.' }
        '0x80240017' = @{ Symbol = 'WU_E_NOT_APPLICABLE'; Category = 'Install'; Severity = 'Low'; Description = 'Update is not applicable to this server OS/build.' }
        '0x8024000c' = @{ Symbol = 'WU_E_NOOP'; Category = 'Info'; Severity = 'Low'; Description = 'No operation required.' }
        '0x80240004' = @{ Symbol = 'WU_E_NOT_INITIALIZED'; Category = 'Services'; Severity = 'Medium'; Description = 'Update Agent object not initialized.' }
        '0x8024200d' = @{ Symbol = 'WU_E_UH_NEEDANOTHERDOWNLOAD'; Category = 'Download'; Severity = 'Medium'; Description = 'Update handler requested re-download because package was incomplete/corrupt.' }
        '0x8024200b' = @{ Symbol = 'WU_E_UH_INSTALLERFAILURE'; Category = 'Install'; Severity = 'High'; Description = 'One or more update installers failed.' }
        '0x80242014' = @{ Symbol = 'WU_E_UH_POSTREBOOTSTILLPENDING'; Category = 'Reboot'; Severity = 'High'; Description = 'Post-reboot operation for a previous update is still pending.' }
        '0x80242016' = @{ Symbol = 'WU_E_UH_POSTREBOOTUNEXPECTEDSTATE'; Category = 'Servicing/Reboot'; Severity = 'High'; Description = 'Unexpected servicing state after reboot.' }
    }

    # Remove placeholder entry if present
    $null = $entries.Remove('0x8024402f_alt')

    $script:WUTErrorCatalogCache = $entries
    return $entries
}

function Resolve-WUTErrorCode {
    param([Parameter(Mandatory = $true)][string]$Code)

    $canonical = ConvertTo-WUTCanonicalErrorCode -Code $Code
    $catalog = Get-WUTErrorCatalog

    if ($catalog.ContainsKey($canonical)) {
        $item = $catalog[$canonical]
        return [PSCustomObject]@{
            Code        = $canonical
            Known       = $true
            Symbol      = $item.Symbol
            Category    = $item.Category
            Severity    = $item.Severity
            Description = $item.Description
        }
    }

    return [PSCustomObject]@{
        Code        = $canonical
        Known       = $false
        Symbol      = 'UNKNOWN_HRESULT'
        Category    = 'Unknown'
        Severity    = 'Medium'
        Description = 'Unrecognized error code. Check Windows Update / CBS logs and Microsoft error lookup documentation.'
    }
}

function Extract-WUTErrorCodesFromText {
    param([AllowEmptyString()][string]$Text)

    if ([string]::IsNullOrEmpty($Text)) { return @() }
    $found = New-Object System.Collections.Generic.List[string]
    $seen = @{}
    $pattern = '(?i)\b0x(8[0-9a-f]{7})\b'
    $matches = [regex]::Matches($Text, $pattern)
    foreach ($m in $matches) {
        $code = ('0x' + $m.Groups[1].Value.ToLowerInvariant())
        if (-not $seen.ContainsKey($code)) {
            $seen[$code] = $true
            $found.Add($code)
        }
    }
    return @($found.ToArray())
}
