# WU-T Core Models (PS 4.0 / 5.1 / 7+ compatible - no class/enum/::new)

function New-WUTCheckResult {
    param(
        [Parameter(Mandatory = $true)][string]$CheckId,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Name,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Pass', 'Warning', 'Fail', 'Critical', 'Info', 'Skipped')]
        [string]$Status,
        [Parameter(Mandatory = $true)][string]$Summary,
        [string]$Details = '',
        [hashtable]$Evidence = @{},
        [string[]]$ErrorCodes = @(),
        [string[]]$RemediationIds = @(),
        [int]$DurationMs = 0
    )

    if ($null -eq $Evidence) { $Evidence = @{} }
    if ($null -eq $ErrorCodes) { $ErrorCodes = @() }
    if ($null -eq $RemediationIds) { $RemediationIds = @() }

    return [PSCustomObject]@{
        CheckId        = $CheckId
        Category       = $Category
        Name           = $Name
        Status         = $Status
        Summary        = $Summary
        Details        = $Details
        Evidence       = $Evidence
        ErrorCodes     = @($ErrorCodes)
        RemediationIds = @($RemediationIds)
        DurationMs     = $DurationMs
    }
}

function New-WUTRootCause {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Critical', 'High', 'Medium', 'Low')]
        [string]$Severity,
        [Parameter(Mandatory = $true)]
        [ValidateRange(0, 100)]
        [int]$Confidence,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Explanation,
        [string[]]$Evidence = @(),
        [object[]]$ErrorCodes = @(),
        [string[]]$RemediationIds = @(),
        [bool]$RequiresExternalTeam = $false,
        [string]$ExternalTeamAction = ''
    )

    if ($null -eq $Evidence) { $Evidence = @() }
    if ($null -eq $ErrorCodes) { $ErrorCodes = @() }
    if ($null -eq $RemediationIds) { $RemediationIds = @() }

    return [PSCustomObject]@{
        Id                   = $Id
        Title                = $Title
        Severity             = $Severity
        Confidence           = $Confidence
        Category             = $Category
        Explanation          = $Explanation
        Evidence             = @($Evidence)
        ErrorCodes           = @($ErrorCodes)
        RemediationIds       = @($RemediationIds)
        RequiresExternalTeam = $RequiresExternalTeam
        ExternalTeamAction   = $ExternalTeamAction
    }
}

function New-WUTEndpointResult {
    param(
        [Parameter(Mandatory = $true)]
        [ValidateSet('Current', 'TestProxy', 'TestDirect', 'System')]
        [string]$Profile,
        [Parameter(Mandatory = $true)][string]$Endpoint,
        [Parameter(Mandatory = $true)][string]$Url,
        [string]$Purpose = '',
        [string]$ProxyUsed = 'DIRECT',
        [bool]$DnsResolved = $false,
        [string[]]$ResolvedIPs = @(),
        [bool]$TcpConnected = $false,
        [int]$HttpStatus = 0,
        [string]$HttpStatusText = '',
        [object]$RangeSupported = $null,
        [string]$TlsProtocol = '',
        [string]$CertSubject = '',
        [string]$CertIssuer = '',
        [string]$CertThumbprint = '',
        [string]$CertNotAfter = '',
        [object]$CertValid = $null,
        [bool]$SslInspectionDetected = $false,
        [string]$SslInspectionVendor = '',
        [bool]$RootCaTrusted = $true,
        [bool]$ProxyAuthRequired = $false,
        [string[]]$ProxyAuthSchemes = @(),
        [int]$LatencyMs = 0,
        [ValidateSet('Pass', 'Warning', 'Fail', 'Critical', 'Skipped')]
        [string]$Status = 'Pass',
        [string]$ErrorDetail = '',
        [hashtable]$RawHeaders = @{}
    )

    if ($null -eq $ResolvedIPs) { $ResolvedIPs = @() }
    if ($null -eq $ProxyAuthSchemes) { $ProxyAuthSchemes = @() }
    if ($null -eq $RawHeaders) { $RawHeaders = @{} }

    return [PSCustomObject]@{
        Profile               = $Profile
        Endpoint              = $Endpoint
        Url                   = $Url
        Purpose               = $Purpose
        ProxyUsed             = $ProxyUsed
        DnsResolved           = $DnsResolved
        ResolvedIPs           = @($ResolvedIPs)
        TcpConnected          = $TcpConnected
        HttpStatus            = $HttpStatus
        HttpStatusText        = $HttpStatusText
        RangeSupported        = $RangeSupported
        TlsProtocol           = $TlsProtocol
        CertSubject           = $CertSubject
        CertIssuer            = $CertIssuer
        CertThumbprint        = $CertThumbprint
        CertNotAfter          = $CertNotAfter
        CertValid             = $CertValid
        SslInspectionDetected = $SslInspectionDetected
        SslInspectionVendor   = $SslInspectionVendor
        RootCaTrusted         = $RootCaTrusted
        ProxyAuthRequired     = $ProxyAuthRequired
        ProxyAuthSchemes      = @($ProxyAuthSchemes)
        LatencyMs             = $LatencyMs
        Status                = $Status
        ErrorDetail           = $ErrorDetail
        RawHeaders            = $RawHeaders
    }
}

function New-WUTRemediationAction {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Low', 'Medium', 'High')]
        [string]$RiskTier,
        [Parameter(Mandatory = $true)][string]$Category,
        [Parameter(Mandatory = $true)][string]$Description,
        [Parameter(Mandatory = $true)][string]$ManualCommand,
        [string]$BackupDescription = '',
        [bool]$RequiresReboot = $false,
        [bool]$CanAutoRun = $true,
        [scriptblock]$Execute = $null,
        [scriptblock]$Verify = $null
    )

    return [PSCustomObject]@{
        Id                = $Id
        Title             = $Title
        RiskTier          = $RiskTier
        Category          = $Category
        Description       = $Description
        ManualCommand     = $ManualCommand
        BackupDescription = $BackupDescription
        RequiresReboot    = $RequiresReboot
        CanAutoRun        = $CanAutoRun
        Execute           = $Execute
        Verify            = $Verify
    }
}

function New-WUTRemediationOutcome {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Title,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Low', 'Medium', 'High')]
        [string]$RiskTier,
        [Parameter(Mandatory = $true)]
        [ValidateSet('Applied', 'WhatIf', 'Skipped', 'Failed')]
        [string]$ActionTaken,
        [string]$BackupPath = '',
        [object]$Verified = $null,
        [string]$VerificationMessage = '',
        [bool]$RebootRecommended = $false,
        [string]$Details = '',
        [string]$Timestamp = ''
    )

    if ([string]::IsNullOrEmpty($Timestamp)) {
        $Timestamp = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
    }

    return [PSCustomObject]@{
        Id                  = $Id
        Title               = $Title
        RiskTier            = $RiskTier
        ActionTaken         = $ActionTaken
        BackupPath          = $BackupPath
        Verified            = $Verified
        VerificationMessage = $VerificationMessage
        RebootRecommended   = $RebootRecommended
        Details             = $Details
        Timestamp           = $Timestamp
    }
}
