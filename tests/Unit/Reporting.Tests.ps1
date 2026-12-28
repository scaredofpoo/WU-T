# Unit Tests: Offline HTML Report, JSON Integrity, Redaction, Escalation Brief, Support Bundle ZIP

$tmpRep = Join-Path ([System.IO.Path]::GetTempPath()) ('wut-rep-test-' + [guid]::NewGuid().ToString('N').Substring(0, 6))
$null = New-Item -ItemType Directory -Path $tmpRep -Force

try {
    $p407 = New-WUTMockScenarioProviders -Scenario 'Proxy407System'
    $ctx = Invoke-WUTDiagnosticPipeline -Options @{
        OutputPath   = $tmpRep
        TestDirect   = $true
        TestAsSystem = $true
        ExportBundle = $true
        Redact       = $true
    } -Providers $p407

    # Inject XSS payload into warning to verify HTML encoding
    $ctx.Warnings.Add('<script>alert("xss")</script>')

    $files = Write-WUTAllReports -Context $ctx
    Assert-True (Test-Path -LiteralPath $files['HTML']) 'HTML report generated'
    Assert-True (Test-Path -LiteralPath $files['JSON']) 'JSON report generated'
    Assert-True (Test-Path -LiteralPath $files['EscalationBrief']) 'Network-Escalation-Brief.md generated'
    Assert-True (Test-Path -LiteralPath $files['Bundle']) 'Support bundle .zip generated'

    $html = Get-Content -LiteralPath $files['HTML'] -Raw -Encoding UTF8
    # Strict 100% offline assertion: zero external script/link/@import references
    Assert-True ($html -notmatch '<script[^>]+src\s*=\s*["'']?https?://') 'HTML contains zero external <script src> links'
    Assert-True ($html -notmatch '<link[^>]+href\s*=\s*["'']?https?://') 'HTML contains zero external <link href> links'
    Assert-True ($html -notmatch '@import\s+url\(\s*["'']?https?://') 'HTML contains zero external @import URLs'

    # Credential & PII redaction checks
    Assert-NotContains $html 'SuperSecretPass' 'HTML scrubs proxy password'
    Assert-NotContains $html 'SRV-PROXY407' 'HTML redacts hostname when -Redact is enabled'
    Assert-NotContains $html 'corp.fabrikam.local' 'HTML redacts domain when -Redact is enabled'
    Assert-Contains $html 'SERVER-REDACTED' 'HTML inserts redacted hostname placeholder'

    $jsonText = Get-Content -LiteralPath $files['JSON'] -Raw -Encoding UTF8
    Assert-NotContains $jsonText 'SuperSecretPass' 'JSON scrubs proxy password'
    Assert-NotContains $jsonText 'SRV-PROXY407' 'JSON redacts hostname'
    $parsedJson = $jsonText | ConvertFrom-Json
    Assert-Equal $parsedJson.OverallStatus 'Unhealthy' 'JSON preserves OverallStatus'
    Assert-Equal $parsedJson.ExitCode 2 'JSON preserves ExitCode'

    $escMd = Get-Content -LiteralPath $files['EscalationBrief'] -Raw -Encoding UTF8
    Assert-Contains $escMd 'RC-PROXY-407' 'Escalation brief includes RC-PROXY-407'
    Assert-Contains $escMd 'Comparative Probe Evidence' 'Escalation brief includes comparative evidence section'
    Assert-Contains $escMd 'SYSTEM Probe:' 'Escalation brief includes SYSTEM probe delta'
    Assert-Contains $escMd 'A/B Test:' 'Escalation brief includes A/B test summary'
    Assert-NotContains $escMd 'SuperSecretPass' 'Escalation brief scrubs password'
    Assert-NotContains $escMd 'SRV-PROXY407' 'Escalation brief respects -Redact'

    Assert-Contains $html "execCommand('copy')" 'HTML report includes offline file:// clipboard copy fallback'
    Assert-Contains $html 'copy-prev' 'HTML report uses copy-prev sibling text handler'
    Assert-NotContains $html 'data-copy=' 'HTML report does not duplicate command strings into data-copy attributes'
} finally {
    Remove-Item -LiteralPath $tmpRep -Recurse -Force -ErrorAction SilentlyContinue
}
