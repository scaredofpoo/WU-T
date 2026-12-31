# WU-T — Windows Server Windows Update Troubleshooter

**WU-T** is a zero-dependency PowerShell diagnostic and tiered remediation tool built for Windows Server engineers dealing with Windows Updates failing to download or install — especially behind corporate proxies, SSL inspection appliances, or internal WSUS infrastructure.

## Highlights

- **Update Modes:** Direct-to-Microsoft (via corporate proxy/firewall) and WSUS, plus automatic detection of misconfigured Hybrid / Dual-Scan states.
- **OS Coverage:** Windows Server 2016–2025, plus graceful legacy support for **Windows Server 2012 R2** (TLS 1.2 Schannel/WinHTTP/.NET checks, SHA-2 KB4474419/KB4490628 checks, legacy `WindowsUpdate.log`, `qmgr*.dat`, PS 4.0/5.1 compatible syntax).
- **Full-Stack Proxy & TLS Diagnostics:**
  - Compares WinHTTP (`netsh` + language-independent binary `WinHttpSettings` parse), WinINET Current User, `HKU\.DEFAULT` (`NT AUTHORITY\SYSTEM`), `ProxySettingsPerUser`, WPAD DNS, PAC reachability, and environment variables.
  - Pure-`.NET` (zero `Add-Type`) live endpoint matrix probing `HTTP CONNECT`, TLS certificate chains, SSL-inspection MITM vendor detection (Zscaler, Palo Alto, BlueCoat, Forcepoint, Netskope, Fortinet, Sophos, Cisco Umbrella, Squid, Internal CA), HTTP `206 Partial Content` Range-header validation on CDN downloads, CRL/OCSP, and WSUS virtual directories.
  - Opt-in **`-TestAsSystem`** live probe executed as `NT AUTHORITY\SYSTEM` via a self-deleting one-shot scheduled task.
  - Side-by-side **A/B proxy comparison** via `-TestProxy <url>` and `-TestDirect`.
- **Production-Safe Default + `-Deep`, `-OfflineSearch`, & `-Checks`:** Fast read-only triage by default, out-of-process WUA COM worker with hard kill timeout (never hangs the main script), offline cached metadata search (`-OfflineSearch`), active vs. historical failure distinction, and selective category runs (`-Checks Proxy,Network`).
- **Working vs. Broken Server Differential Comparison (`-CompareWith`):** Run WU-T on a known-good server, then pass its `report.json` to a failing server to get an instant side-by-side diff across OS/TLS, Policy/WSUS, Proxy stack, Endpoint/TLS matrix, Services/BITS, Storage/Servicing, and Check regressions (in Console, HTML **Server Comparison** tab, and JSON).
- **Tiered Remediation Engine (Read-Only by Default):** `Low` / `Medium` / `High` risk actions with `-WhatIf` preview, executable `netsh winhttp dump` rollback backups, active servicing (`TiWorker`/`TrustedInstaller`) & reparse-point safety guards, audit log, post-fix verification, and a strict **never auto-reboots** guarantee.
- **Self-Contained Offline Reporting:** Colorized ASCII-safe Server Core console summary, 100%-offline HTML5 report (zero external CDNs, dark/light toggle, 7 tabs including Server Comparison, filters, copy buttons), structured JSON, ready-to-send **`Network-Escalation-Brief.md`**, and opt-in `.zip` support bundle.

For full parameter docs, remediation action catalog, baseline schema, and workflows, see **[USER_GUIDE.md](USER_GUIDE.md)**.

---

## Quick Start

Copy the single portable script `dist/Invoke-WUTroubleshooter.ps1` to your target server and run from an elevated PowerShell prompt:

```powershell
# Default: runs fast read-only diagnosis, saves reports, and opens the interactive menu
.\Invoke-WUTroubleshooter.ps1

# One-shot non-interactive CLI run (saves HTML + JSON + Escalation Brief and exits)
.\Invoke-WUTroubleshooter.ps1 -NoMenu

# Direct comparison against a working server's report.json
.\Invoke-WUTroubleshooter.ps1 -CompareWith .\SRV-GOOD_20261228_report.json

# Selective fast category check (e.g., proxy + endpoint matrix only)
.\Invoke-WUTroubleshooter.ps1 -Checks Proxy,Network

# Offline cached WUA metadata search (local DataStore.edb, no internet scan)
.\Invoke-WUTroubleshooter.ps1 -OfflineSearch

# Side-by-side A/B proxy comparison (current vs alternate proxy vs direct)
.\Invoke-WUTroubleshooter.ps1 -TestProxy "http://proxy-alt.company.internal:8080" -TestDirect

# Test actual NT AUTHORITY\SYSTEM proxy behavior (Admin required)
.\Invoke-WUTroubleshooter.ps1 -TestAsSystem

# Deep diagnosis (DISM /ScanHealth + live/offline WUA search + ETL merge)
.\Invoke-WUTroubleshooter.ps1 -Deep

# Compare server against a company baseline JSON & anonymize report before sharing
.\Invoke-WUTroubleshooter.ps1 -ConfigPath .\baseline.json -Redact -ExportBundle

# Silent RMM / CI mode (writes JSON/HTML/brief and returns exit code without console noise)
.\Invoke-WUTroubleshooter.ps1 -Quiet -OutputPath C:\Temp\WU-T_Out

# Force sequential endpoint probes (e.g., strict EDR or debugging)
.\Invoke-WUTroubleshooter.ps1 -NoParallel

# Preview remediation safely (zero system changes)
.\Invoke-WUTroubleshooter.ps1 -Remediate -WhatIf

# Automatically apply Low-risk fixes only (with backups & verification)
.\Invoke-WUTroubleshooter.ps1 -Remediate -AutoApproveLowRisk

# Apply a specific remediation action non-interactively
.\Invoke-WUTroubleshooter.ps1 -Remediate -RemediationIds REM-WINHTTP-BYPASS-WSUS -Force
```

---

## Exit Codes (RMM / Automation Ready)

| Code | Meaning |
| --- | --- |
| `0` | Healthy — no warnings or blocking issues |
| `1` | Degraded — warnings detected, no critical/blocking failures |
| `2` | Unhealthy — fail/critical root causes detected |
| `3` | Remediation applied (check `RebootRecommended` in report; never auto-reboots) |
| `4` | Fatal tool execution error |

---

## Authenticode Signing

`dist/Invoke-WUTroubleshooter.ps1` is emitted as **UTF-8 with BOM + CRLF** with no external dependencies, ready for enterprise code signing:

```powershell
$cert = Get-Item Cert:\CurrentUser\My\<THUMBPRINT>
Set-AuthenticodeSignature -FilePath .\dist\Invoke-WUTroubleshooter.ps1 -Certificate $cert -TimestampServer http://timestamp.digicert.com
```

---

## Architecture

```
src/
  Core/          Models, 90+ HRESULT ErrorCatalog, Context/Baseline/Redaction, Providers (mockable)
  Diagnostics/   01-SystemAndOS .. 07-LogsAndHistory
  Analysis/      Correlator (21 cross-layer rules + Network Escalation), Comparator (working vs. broken server diff)
  Remediation/   Remediator (14 tiered actions, WhatIf, backups, audit log, verify)
  Reporting/     ConsoleReporter, HtmlReporter (offline), JsonAndBundleReporter, InteractiveMenu
  Entrypoint.ps1 Top-level CLI entrypoint
build/
  Build-Bundle.ps1  Builds dist/Invoke-WUTroubleshooter.ps1 with SHA-256 manifest
config/
  baseline.example.json
tests/
  Fixtures/      9 realistic Windows Server synthetic fixtures
  Unit/          Core, Diagnostics, Correlator, Remediation, Reporting, Bundle & AST compatibility tests
```

## Building & Running Tests

```powershell
# Rebuild single-file portable script
pwsh -NoProfile -File ./build/Build-Bundle.ps1

# Run full automated test suite (including PS 4.0/5.1 AST compatibility checks)
pwsh -NoProfile -File ./tests/Run-Tests.ps1
```
