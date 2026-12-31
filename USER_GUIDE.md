# WU-T User Guide (v1.2.1)

**WU-T** (`dist/Invoke-WUTroubleshooter.ps1`) is a zero-dependency PowerShell tool for diagnosing and remediating Windows Update issues on **Windows Server 2012 R2 through 2025** — including corporate proxies, SSL inspection appliances, and internal WSUS environments.

- **Read-only by default** — never modifies the server unless you explicitly pass `-Remediate` or choose Option 8 inside the interactive menu.
- **Interactive menu by default** — running with no arguments runs a fast read-only scan, saves reports, and opens the 1–11 console menu; pass `-NoMenu` (or `-Quiet` / any one-shot CLI flag) for headless automation.
- **Never auto-reboots** — flags `RebootRecommended` when a fix needs a restart.
- **Zero external dependencies** — no modules to install, no `Add-Type` compilation, no CDN calls in generated HTML reports.
- **Server Core & RMM friendly** — pure ASCII console output and deterministic exit codes (`0`–`4`).

---

## 1. Requirements & Compatibility

| Requirement | Details |
| --- | --- |
| **Operating Systems** | Windows Server 2016, 2019, 2022, 2025 (full support), plus graceful legacy support for **Windows Server 2012 R2** (TLS 1.2, SHA-2 KB4474419/KB4490628, legacy `WindowsUpdate.log`, `qmgr*.dat`) |
| **PowerShell** | Windows PowerShell 5.1, PowerShell 7+, and PS 4.0-compatible syntax on Server 2012 R2 |
| **Edition** | Desktop Experience and Windows Server Core |
| **Elevation** | Recommended (Administrator). If run non-elevated, WU-T runs user-accessible checks and gracefully marks admin-only checks (`HKU\.DEFAULT`, `DISM`, `-TestAsSystem`, `-Remediate`) as `Skipped`. |
| **Language Mode** | FullLanguage gives full `.NET` socket/TLS/parallel features; Constrained Language Mode degrades gracefully (sequential fallback). |

---

## 2. Quick Start

Copy the single portable script `dist/Invoke-WUTroubleshooter.ps1` to the target server, open an **elevated PowerShell** prompt, and run:

```powershell
# Default: fast read-only diagnosis + guided interactive menu (15–30s)
.\Invoke-WUTroubleshooter.ps1

# One-shot headless run (prints summary, saves reports, and exits)
.\Invoke-WUTroubleshooter.ps1 -NoMenu
```

If PowerShell blocks unsigned scripts on your server:

```powershell
powershell.exe -NoProfile -ExecutionPolicy Bypass -File .\Invoke-WUTroubleshooter.ps1
```

*(For permanent enterprise deployment, sign the script with your internal code-signing certificate — see [Section 10](#10-authenticode-signing--troubleshooting).)*

After running, WU-T saves timestamped reports to `.\WU-T_Reports\<Hostname>_<RunId>\` and opens the interactive console menu.

---

## 3. Complete CLI Parameter Reference

All parameters belong to `dist/Invoke-WUTroubleshooter.ps1` (and `src/Entrypoint.ps1`).

| Parameter | Type | Default | Description |
| --- | --- | --- | --- |
| `-Deep` | Switch | Off | Runs heavier checks: live WUA search probe (isolated worker), offline cached WUA search, `DISM /Online /Cleanup-Image /ScanHealth` (10m timeout), and `Get-WindowsUpdateLog` ETL merge on Server 2016+ (Admin required). |
| `-OfflineSearch` | Switch | Off | Runs a fast offline WUA metadata search (`$searcher.Online = $false`) against the local `DataStore.edb` cache inside an isolated worker process. |
| `-Checks <cat[]>` | String[] | `@('All')` | Selective category filter. Supported values: `All`, `System`, `Policy`, `Proxy`, `Network`, `Services`, `Storage`, `Logs`. Selecting `Network` automatically includes `Policy` and `Proxy`. |
| `-CompareWith <path>` | String | `""` | Path to a known-good working server's `report.json` to produce a side-by-side differential diagnosis (Console, HTML **Server Comparison** tab, and `report.json`). |
| `-WuaTimeoutSeconds <int>` | Int | `90` | Hard wall-clock timeout in seconds for the out-of-process WUA COM worker. If WUA COM hangs, only the child worker is killed and the last completed stage is reported. |
| `-TestProxy <url>` | String | `""` | Runs a side-by-side **A/B comparison** probing the full endpoint matrix through an alternate proxy URL (e.g. `http://proxy2.corp.internal:8080`). Any embedded credentials are immediately scrubbed from logs/reports. |
| `-TestDirect` | Switch | Off | Runs a side-by-side **A/B comparison** probing all endpoints directly (bypassing any configured proxy). |
| `-TestAsSystem` | Switch | Off | **Admin only.** Executes a live HTTP/Range probe as `NT AUTHORITY\SYSTEM` via a temporary, self-deleting one-shot scheduled task (`WU-T-SystemProbe-<8hex>`). Cleans up task and temp files inside `finally`. |
| `-Remediate` | Switch | Off | **Admin only** (except with `-WhatIf`). Invokes the tiered Remediation Engine (`Low` / `Medium` / `High` risk) with executable rollback backups, servicing/reparse safety guards, audit log, and post-fix verification. |
| `-RemediationIds <id[]>` | String[] | `@()` | One or more specific remediation IDs to target when used with `-Remediate` (see [Section 6](#6-remediation-engine--action-catalog)). |
| `-AutoApproveLowRisk` | Switch | Off | During non-interactive `-Remediate`, automatically applies only **`Low`** risk actions; `Medium` and `High` actions are logged as `Skipped`. |
| `-Force` | Switch | Off | Confirms explicitly named `-RemediationIds` actions during non-interactive `-Remediate` runs. |
| `-WhatIf` | Switch | Off | Standard PowerShell dry-run (`SupportsShouldProcess`). Shows exact remediation commands and planned backup folder with **zero system mutations**. |
| `-Interactive` | Switch | Auto | Forces the guided 1–11 Windows Server Core compatible console menu (opens automatically by default when run with no arguments; see [Section 5](#5-interactive-console-menu--interactive)). |
| `-NoMenu` | Switch | Off | Disables the default interactive menu and runs a single non-interactive diagnostic pass (alias: `-NonInteractive`). |
| `-ConfigPath <path>` | String | `""` | Path to a corporate baseline JSON file (see [Section 8](#8-baseline-configuration-schema)) to detect drift in proxy, bypass list, update mode, WSUS URL, corporate CA, and patch age. |
| `-OutputPath <dir>` | String | `.\WU-T_Reports` | Root directory where timestamped report folders are created. |
| `-ConsoleOnly` | Switch | Off | Prints the console report without writing any files to disk. |
| `-Quiet` | Switch | Off | Suppresses the console report banner and tables (ideal for RMM/CI jobs reading `report.json` and exit codes). |
| `-NoParallel` | Switch | Off | Disables `RunspacePool` parallel endpoint probing and runs probes sequentially. |
| `-ExportBundle` | Switch | Off | Packages all generated reports plus sanitized raw diagnostic snapshots into a `.zip` support bundle. |
| `-Redact` | Switch | Off | Anonymizes hostnames, domains, internal FQDNs, private RFC1918 IPs, and `DOMAIN\user` references across console, HTML, JSON, Markdown, and `.zip` bundle outputs (while preserving Windows paths, registry names, and `NT AUTHORITY\SYSTEM`). |
| `-TimeoutSeconds <int>` | Int | `15` | Per-endpoint network probe timeout in seconds. |
| `-SkipExit` | Switch | Off | For in-process callers/automated tests: returns the diagnostic context object instead of calling `exit`. |

---

## 4. Common Operator Workflows

### A. Fast Production-Safe Triage (Default)
Safe to run during business hours on production servers (~15–30s, read-only):

```powershell
.\Invoke-WUTroubleshooter.ps1
```

Checks: OS/TLS 1.2/SHA-2/Clock skew, Policy & WSUS/Dual-Scan, WinHTTP vs WinINET vs `HKU\.DEFAULT` proxy layers, WPAD/PAC, live endpoint/TLS/HTTP-206 Range matrix, core services & BITS queue/DB, disk/WinRE partition/pending reboot/`DataStore.edb` & ESE logs/`DISM /CheckHealth`/patch freshness, Event Logs (active vs. historical failures), `ReportingEvents.log`, `CBS.log` (including `0x800f0816` & DPX staging markers), legacy `WindowsUpdate.log`, and deduplicated WUA history via an isolated worker process.

### B. Direct Comparison Against a Working Server (`-CompareWith`)
When one server patches cleanly and another in the same subnet/OU fails:

```powershell
# Step 1: Run WU-T on the WORKING server
.\Invoke-WUTroubleshooter.ps1 -OutputPath C:\Temp\WU-T_Good

# Step 2: Copy the working server's report.json to the FAILING server and compare
.\Invoke-WUTroubleshooter.ps1 -CompareWith C:\Temp\working-report.json
```

WU-T diffs OS/TLS, Policy/WSUS, Proxy stack, Endpoint/TLS matrix, Services/BITS, Storage/Servicing, and Check-by-Check regressions, highlighting Critical/High differences in the console, `report.json`, and the **Server Comparison** tab in `report.html`.

### C. Corporate Proxy Debugging (A/B + SYSTEM)
When browsing works in Edge/Chrome or curl, but Windows Update fails:

```powershell
# Compare current WinHTTP proxy vs an alternate proxy vs direct egress
.\Invoke-WUTroubleshooter.ps1 `
    -TestProxy "http://proxy-alt.company.internal:8080" `
    -TestDirect

# Test directly as NT AUTHORITY\SYSTEM to prove HTTP 407 auth failures
.\Invoke-WUTroubleshooter.ps1 -TestAsSystem

# Quick proxy + endpoint check only (skips disk/logs/services)
.\Invoke-WUTroubleshooter.ps1 -Checks Proxy,Network
```

Note: If a static proxy fails DNS or TCP connect on the first endpoint, WU-T automatically **short-circuits** remaining endpoints sharing that same dead proxy so you don't wait `N × TimeoutSeconds`.

### D. Deep Diagnosis & Offline Cached Search
Use during a maintenance window when updates fail to install or scan hangs:

```powershell
# Full deep diagnosis (live + offline WUA search, DISM /ScanHealth, ETL merge)
.\Invoke-WUTroubleshooter.ps1 -Deep

# Quick offline WUA metadata search only (reads local DataStore.edb)
.\Invoke-WUTroubleshooter.ps1 -OfflineSearch -Checks Logs
```

### E. Corporate Baseline Drift Check
Verify a server matches your standard proxy/WSUS/CA configuration:

```powershell
.\Invoke-WUTroubleshooter.ps1 -ConfigPath .\config\baseline.example.json
```

### F. Safe Ticket Sharing (Redacted Escalation Package)
Generate anonymized HTML, JSON, `Network-Escalation-Brief.md`, and a `.zip` bundle for Network/Security teams or Microsoft Support:

```powershell
.\Invoke-WUTroubleshooter.ps1 -TestDirect -TestAsSystem -Redact -ExportBundle
```

*(Embedded proxy passwords and `Proxy-Authorization` / `Authorization` headers are **always** scrubbed — even without `-Redact`.)*

### G. Silent RMM / Automation Mode
Run cleanly via RMM/SCCM/WinRM with zero console noise and deterministic exit codes:

```powershell
.\Invoke-WUTroubleshooter.ps1 -Quiet -OutputPath C:\Temp\WU-T_Out
Write-Output "WU-T Exit Code: $LASTEXITCODE"
```

### H. Hardened / Strict EDR Servers
If EDR flags multi-threaded runspaces or you want step-by-step sequential probing:

```powershell
.\Invoke-WUTroubleshooter.ps1 -NoParallel -TimeoutSeconds 10
```

---

## 5. Interactive Console Menu (`-Interactive`)

Launching with `-Interactive` runs an initial fast diagnosis and opens a 100% Server Core compatible menu:

```text
=========================================================================
  WU-T Interactive Troubleshooting Menu  |  SRV-APP-01
=========================================================================
  Current Status: Unhealthy | Root Causes: 2 | Mode: Direct-to-Microsoft
-------------------------------------------------------------------------
  1. Run Fast Production-Safe Diagnosis (Read-Only)
  2. Run Deep Diagnosis (DISM ScanHealth + WUA Probe + ETL Merge)
  3. Run Proxy A/B Comparison Tester (Alternate Proxy / Direct)
  4. Run NT AUTHORITY\SYSTEM Proxy Probe (Admin only)
  5. Run Offline Cached Update Search (WUA Local DB)
  6. Compare Against a Working Server (report.json)
  7. View Ranked Root Causes & Decoded Errors
  8. Launch Guided Tiered Remediation Wizard (with WhatIf preview)
  9. Generate / View Network Team Escalation Brief
 10. Export Diagnostic Support Bundle (.zip)
 11. Exit
-------------------------------------------------------------------------
```

| Option | Behavior |
| --- | --- |
| **1** | Re-runs fast read-only diagnosis and prints the full console report. |
| **2** | Re-runs full `-Deep` diagnosis (`DISM /ScanHealth`, live + offline WUA search, ETL merge). |
| **3** | Prompts for an alternate proxy URL (optional) and whether to also test `DIRECT` (`[Y/N]`), then prints the A/B comparison matrix. |
| **4** | Checks elevation and executes the temporary `NT AUTHORITY\SYSTEM` scheduled-task probe. |
| **5** | Runs a fast offline cached WUA metadata search (`$searcher.Online = $false`) against the local `DataStore.edb` in an isolated worker process. |
| **6** | Prompts for a working server's `report.json` path and prints a side-by-side differential comparison (OS/TLS, Policy/WSUS, Proxy, Endpoints, Services, Storage, Check regressions). |
| **7** | Displays ranked root causes plus the full decoded HRESULT error table. |
| **8** | Offers a `-WhatIf` preview first, then prompts per remediation action: **`[Y]es / [N]o / [W]hatIf / [S]kip all`**, color-coded by risk tier (`Low` = Cyan, `Medium` = Yellow, `High` = Red). |
| **9** | Prints the Markdown `Network-Escalation-Brief.md` directly in the console (or confirms no external escalation is needed). |
| **10** | Generates reports if not yet written, then creates the `.zip` support bundle. |
| **11** | Exits cleanly and returns the final exit code. |

---

## 6. Remediation Engine & Action Catalog

### Safety Model
- **Disabled by default** — requires `-Remediate` or Interactive Option 8.
- **Requires elevation** — refuses mutations if not Administrator (dry-run `-WhatIf` is allowed non-elevated).
- **Pre-change backups & executable rollback** — saved to `WU-T_Backups\<Hostname>_<RunId>\` (executable `winhttp-before.netsh` for `netsh -f` rollback, registry JSON exports, service snapshots, SDDL backups, and timestamped `.bak.<stamp>` folder renames).
- **Active servicing & reparse-point guards** — `REM-WUCACHE-RESET` refuses to run if `TiWorker`, `TrustedInstaller`, `MoUsoCoreWorker`, or `wuauclt` are active (with a TOCTOU recheck right before rename) or if `SoftwareDistribution\DataStore` is a reparse point/junction; WinHTTP actions validate hostnames and reject unsafe quotes/newlines before calling `netsh.exe`.
- **Audit trail** — writes both `remediation-audit.json` (always a JSON array) and `remediation-audit.log`.
- **Post-fix verification** — each action runs a targeted verification check immediately after execution.
- **Never auto-reboots** — sets `RebootRecommended = true` and prints a maintenance-window reminder.

### Remediation Examples

```powershell
# 1. Dry-run preview of all recommended fixes (zero changes)
.\Invoke-WUTroubleshooter.ps1 -Remediate -WhatIf

# 2. Apply ONLY Low-risk fixes automatically
.\Invoke-WUTroubleshooter.ps1 -Remediate -AutoApproveLowRisk

# 3. Apply specific action(s) non-interactively
.\Invoke-WUTroubleshooter.ps1 -Remediate -RemediationIds REM-WINHTTP-BYPASS-WSUS -Force

# 4. Set an explicit WinHTTP proxy discovered via A/B testing
.\Invoke-WUTroubleshooter.ps1 `
    -TestProxy "http://good-proxy.company.internal:8080" `
    -Remediate -RemediationIds REM-WINHTTP-SET -Force
```

### All 14 Remediation Actions

| ID | Risk | Category | Reboot Rec. | What It Does |
| --- | --- | --- | --- | --- |
| `REM-SVC-REPAIR` | `Low` | Services | No | Repairs Disabled startup types and starts `cryptsvc`, `bits`, `wuauserv`, `trustedinstaller`, `msiserver`. |
| `REM-BITS-CLEAR` | `Low` | BITS | No | Backs up and removes BITS transfer jobs stuck in `Error` / `TransientError`. |
| `REM-TIME-RESYNC` | `Low` | System/Time | No | Starts `w32time` (Automatic) and runs `w32tm /resync /force`. |
| `REM-WINHTTP-BYPASS-WSUS` | `Low` | Proxy/WSUS | No | Validates WSUS hostname, saves `winhttp-before.netsh`, and appends the WSUS host to the existing WinHTTP bypass list. |
| `REM-WINHTTP-IMPORT` | `Medium` | Proxy | No | Saves `winhttp-before.netsh` and runs `netsh winhttp import proxy source=ie` to align WinHTTP with WinINET. |
| `REM-WINHTTP-SET` | `Medium` | Proxy | No | Saves `winhttp-before.netsh`, validates inputs, and sets WinHTTP proxy (from `-TestProxy`, `-ConfigPath`, or WinINET) plus `<local>`, baseline bypass entries, and WSUS host. |
| `REM-WINHTTP-RESET` | `Medium` | Proxy | No | Saves `winhttp-before.netsh` and resets WinHTTP to `DIRECT` (`netsh winhttp reset proxy`). |
| `REM-WUCACHE-RESET` | `Medium` | Cache | No | Guards against active servicing (`TiWorker`/`TrustedInstaller`/`MoUsoCoreWorker`/`wuauclt`) and DataStore reparse points, stops WU/BITS/Crypto services, renames `SoftwareDistribution`, `catroot2`, and present `qmgr.db`/`qmgr*.dat` with `.bak.<stamp>`, restarts services, and polls for `DataStore.edb` recreation. |
| `REM-WSUS-RESETID` | `Medium` | WSUS | No | Clears `SusClientId` and `SusClientIdValidation`, restarts `wuauserv`, runs `wuauclt /resetauthorization /detectnow` and `UsoClient StartScan` (2016+). |
| `REM-TLS12-ENABLE` | `High` | TLS/SSL | **Yes** | Enables TLS 1.2 across Schannel Client, WinHTTP (x64 & WOW6432 `DefaultSecureProtocols=0xA80`), and .NET Framework `SchUseStrongCrypto=1`. |
| `REM-DISM-RESTORE` | `High` | Servicing/CBS | **Yes** | Runs `DISM /Online /Cleanup-Image /RestoreHealth` (20m timeout) and verifies with `/CheckHealth`. |
| `REM-SFC-SCAN` | `High` | Servicing/CBS | **Yes** | Runs `sfc.exe /scannow` (15m timeout). |
| `REM-WU-REREGISTER` | `High` | Services | **Yes** | Re-registers 8 core WU/BITS/Crypto COM DLLs via `regsvr32.exe /s`. |
| `REM-WUA-RESET-SDDL` | `High` | Permissions | No | Restores distinct Microsoft default SDDL descriptors on `wuauserv` and `bits`. |

---

## 7. Output Artifacts

Unless `-ConsoleOnly` is passed, each run writes to `.\WU-T_Reports\<Hostname>_<RunId>\` (or your custom `-OutputPath`):

| File | Always Created? | Contents |
| --- | --- | --- |
| `report.html` | Yes | Self-contained offline HTML5 dashboard (light/dark toggle, KPI cards, 7 tabs including **Server Comparison**, search & status filters, offline `file://` clipboard Copy buttons). |
| `report.json` | Yes | Complete structured report payload (`RootCauses`, `Checks`, `EndpointResults`, `LogsState`, `RemediationOutcomes`, `NetworkEscalation`, `ComparisonReport`, `ExitCode`). |
| `Network-Escalation-Brief.md` | When external action is needed | Ready-to-send ticket with failing endpoints, TLS/MITM issuer details, A/B proxy & `SYSTEM` probe comparisons, and required Microsoft/WSUS allow-list URLs. |
| `WU-T_Bundle_<Host>_<RunId>.zip` | Only with `-ExportBundle` | Compressed archive containing all reports above plus `raw/` sanitized snapshots (`policy-snapshot.json`, `proxy-snapshot.txt`, `services-and-bits.json`, `cbs-errors.txt`, `reporting-failures.txt`, legacy log errors). |

---

## 8. Baseline Configuration Schema

Use `-ConfigPath` with a JSON file modeled on [config/baseline.example.json](config/baseline.example.json):

```json
{
  "expectedWinHttpProxy": "http://proxy.company.internal:8080",
  "expectedWinHttpBypass": [
    "<local>",
    "*.company.internal",
    "wsus01.company.internal"
  ],
  "expectedUpdateMode": "WSUS",
  "expectedWsusServer": "http://wsus01.company.internal:8530",
  "expectedCorporateCA": "Company Root CA",
  "expectedCorporateCAThumbprint": "",
  "extraEndpoints": [
    {
      "name": "Internal Repo",
      "url": "https://packages.company.internal/health",
      "checkRange": false
    }
  ],
  "maxDaysSinceLastUpdate": 45
}
```

| Field | Purpose |
| --- | --- |
| `expectedWinHttpProxy` | Expected static WinHTTP proxy URL (flags `PRX-008` drift if mismatched). |
| `expectedWinHttpBypass` | Required substrings inside the WinHTTP bypass list. |
| `expectedUpdateMode` | Expected mode: `Direct-to-Microsoft` or `WSUS`. |
| `expectedWsusServer` | Expected `WUServer` URL (case-insensitive, trailing slash ignored). |
| `expectedCorporateCA` | Optional corporate Root CA substring used when identifying SSL-inspection issuers. |
| `expectedCorporateCAThumbprint` | Reserved optional thumbprint metadata for corporate CA tracking. |
| `extraEndpoints` | Additional URLs (string or `{ name, url, checkRange }`) probed in the endpoint matrix. |
| `maxDaysSinceLastUpdate` | Warning threshold for patch freshness check `STR-006` (default: `90`). |

---

## 9. Exit Codes

| Exit Code | Meaning |
| --- | --- |
| `0` | **Healthy** — no warnings, failures, or critical root causes. |
| `1` | **Degraded** — warnings detected (e.g., pending reboot, minor clock skew, baseline drift), no blocking failures. |
| `2` | **Unhealthy** — one or more `Fail` or `Critical` checks/root causes detected. |
| `3` | **Remediation Applied** — at least one remediation action ran successfully (check `RebootRecommended`; WU-T never auto-reboots). |
| `4` | **Fatal Error** — unhandled runtime error (e.g., invalid `-ConfigPath`). |

---

## 10. Authenticode Signing & Troubleshooting

### Code Signing
`dist/Invoke-WUTroubleshooter.ps1` is emitted as **UTF-8 with BOM + CRLF** so it signs cleanly:

```powershell
$cert = Get-Item Cert:\CurrentUser\My\<THUMBPRINT>
Set-AuthenticodeSignature -FilePath .\dist\Invoke-WUTroubleshooter.ps1 `
    -Certificate $cert `
    -TimestampServer http://timestamp.digicert.com
```

### Troubleshooting Tips
- **Admin-only checks show `Skipped`:** Re-run from an elevated PowerShell prompt (`Run as Administrator`).
- **Slow scans behind a dead proxy:** Dead proxies short-circuit after the first failed endpoint; reduce `-TimeoutSeconds` (e.g. `-TimeoutSeconds 5`) for even faster triage.
- **Internal HTTPS WSUS cert flagged:** Internal enterprise CAs on `WSUS*` endpoints are **not** flagged as SSL-inspection MITM, but expired, CN-mismatched, or untrusted certs still trigger `NET-002` Critical / `RC-TLS-CERT-INVALID`.
- **Copy buttons in `report.html` over `file://`:** Built-in `document.execCommand('copy')` fallback handles offline browsers where `navigator.clipboard` is restricted.
- **Building from source / running tests:**
  ```powershell
  pwsh -NoProfile -File ./build/Build-Bundle.ps1
  pwsh -NoProfile -File ./tests/Run-Tests.ps1
  ```
