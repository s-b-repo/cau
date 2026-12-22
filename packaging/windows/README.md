# CAU EDR on Windows — Packaging, Deployment & Operations

This directory contains the WiX installer source (`CAU.wxs`), example configuration (`cau.conf.example`), and draft package-manager manifest templates (`winget/`, `scoop/`).

## Status & Honest Limitations

- **CI Coverage:** GitHub Actions (`native.yml`) natively builds `cau.exe` and `cau-mcp.exe` on Windows x64 (`windows-2025`, MSYS2 UCRT64) and Windows ARM64 (`windows-11-arm`, MSYS2 CLANGARM64) with static `libyara`, runs native smoke tests, and exercises MSI install, major upgrade, log retention, `CauDefend` service start/stop, and uninstall.
- **Code Signing & SmartScreen:** Release binaries and MSIs are Authenticode-signed **only** when signing credentials are configured in the release environment. Unsigned builds trigger SmartScreen warnings. `scripts/sign-windows-installer.ps1` supports two mutually exclusive modes:
  - **PFX mode (default):** `CAU_WINDOWS_CERT_PFX_B64`, `CAU_WINDOWS_CERT_PASSWORD`, `CAU_WINDOWS_TIMESTAMP_URL`.
  - **Azure Trusted Signing (opt-in):** `CAU_WINDOWS_SIGNING_MODE=azure-trusted-signing`, `CAU_AZURE_SIGNING_ENDPOINT` (`https://<region>.codesigning.azure.net`), `CAU_AZURE_SIGNING_ACCOUNT`, `CAU_AZURE_SIGNING_PROFILE`, `CAU_AZURE_SIGNING_DLIB` (path to `Azure.CodeSigning.Dlib.dll`), optional `CAU_AZURE_SIGNING_CORRELATION_ID`, and `CAU_WINDOWS_TIMESTAMP_URL` (defaults to `https://timestamp.acs.microsoft.com`). Requires Windows SDK SignTool `>= 10.0.22621.0`, `.NET 8` runtime, VC++ redistributable, and Azure auth (`az login`/Managed Identity/OIDC with `Artifact Signing Certificate Profile Signer`).
- **PE Manifest & Version Info Templates:** `cau.manifest` (`asInvoker`, `longPathAware=true`, Win10/11 compatibility) and `versioninfo.json` are templates for `goversioninfo` (generate `.syso` before Windows `go build`). Set `IconPath` to your `.ico` and update legal entity fields before publishing.
- **Enterprise GPO ADMX/ADML Templates:** `gpo/CAU.admx` and `gpo/CAU.adml` define `ReportOnly`, `QuarantineStore`, `LogLevel`, and `ConsoleURL` under `HKLM\SOFTWARE\Policies\CAU`. **Note:** `cau.exe` v0.10.0 and `cau-agent` v0.5.0 do **not** read `HKLM\SOFTWARE\Policies\CAU` directly; consume those values from GPO/Intune startup scripts or pass `REPORTONLY=0`/`1` and `cau.conf`. Never store secrets in GPO.
- **`C:\ProgramData` Correlation & Quarantine Policy:** Arbitrary subtrees under `C:\ProgramData\<name>` are **linkable** and quarantinable (malware frequently stages there), while `C:\ProgramData\CAU`, `Microsoft\Windows Defender`, `Microsoft\Windows\WER`, and `Package Cache` stay excluded from both linking and automated quarantine. Shared `Start Menu\Programs\Startup` items stay linkable evidence but are **not** automatically quarantined (human alert only).
- **No Kernel Driver / ELAM / AMSI Provider:** `cau.exe` operates entirely in user space (`ReadDirectoryChangesW`, WMI/CIM, Registry, `OpenProcess`/`NtSuspendProcess`, dynamic WFP sessions). It does **not** register as an ELAM driver, minifilter, AMSI provider, or ETW Threat-Intelligence consumer. Those capabilities require Microsoft Virus Initiative (MVI) membership, WHCP/HLK signing, and an EV code-signing certificate.
- **WFP Network Blocking:** Windows Filtering Platform (`internal/netblock/wfp_windows.go`) uses a **dynamic** session (`FWPM_SESSION_FLAG_DYNAMIC`) and requires a `cgo` build. Filters exist only while `cau defend` or `cau net --interval` is running, and standalone `cau net block`/`unblock`/`blocks`/`clear` commands refuse on Windows. `cau net isolate` / `host.isolate` is not yet implemented for WFP.
- **Pause/Continue Disabled:** `CauDefend` intentionally does **not** advertise `SERVICE_ACCEPT_PAUSE_CONTINUE` so protection cannot be silently paused via `sc pause`. It accepts `Stop`, `Shutdown`, and `Preshutdown`.
- **Notifications (Session 0):** Windows Toast notifications (`cau notify`) work only inside an interactive user session, not under `LocalSystem` (Session 0).
- **Multi-User Watch Scope:** Under `LocalSystem`, `defendWatchRoots` enumerates up to 32 profiles under `%SystemDrive%\Users\*` (plus `Public\Downloads`, `%TEMP%`, and Startup folders) to avoid only watching `systemprofile`.

## Silent Enterprise Deployment (GPO / Intune / SCCM)

Install in default report-only mode:

```powershell
msiexec.exe /i cau-<version>-windows-amd64.msi /qn /norestart /l*v C:\Windows\Temp\cau-install.log
```

Install with active response enabled (`--report-only` omitted):

```powershell
msiexec.exe /i cau-<version>-windows-amd64.msi /qn /norestart REPORTONLY=0 /l*v C:\Windows\Temp\cau-install.log
```

Note for Intune (`.intunewin`): wrap the signed `.msi` with `IntuneWinAppUtil.exe` or deploy as a Line-of-Business MSI with detection rule on the `CauDefend` service / ARP display name `CAU EDR`.

Uninstall:

```powershell
msiexec.exe /x cau-<version>-windows-amd64.msi /qn /norestart
```

The installer:
- Installs to `%ProgramFiles%\CAU` (`cau.exe`, `cau-mcp.exe`, `rules\`, `signatures\`, `completions\cau.ps1`, `LICENSE`).
- Creates `%ProgramFiles%\CAU\Logs` and locks its DACL to `SYSTEM` (`S-1-5-18`) and `BUILTIN\Administrators` (`S-1-5-32-544`) via `icacls.exe`.
- Registers the `CauDefend` Windows Service (`Auto`), configures crash recovery (`sc.exe failure` restart at 5s/15s/60s with `failureflag 1`), and registers the `Application` Event Log source `CauDefend`.
- Preserves `Logs\` across upgrades and uninstalls.

## Microsoft Defender Coexistence & Exclusions

Running two real-time scanners on each other's working files causes unnecessary CPU usage and false-positive noise on quarantine/log metadata (although CAU XOR-masks quarantined blobs so they are not runnable PE files, rule definitions and logs still contain malware string indicators).

When running `CauDefend` alongside Microsoft Defender Antivirus (recommended while CAU has no ELAM/minifilter driver), exclude **only** CAU's protected, admin-owned operational paths — never broad system folders:

```powershell
# Run in elevated PowerShell. Review with your SOC before applying.
Add-MpPreference -ExclusionPath 'C:\Program Files\CAU\rules'
Add-MpPreference -ExclusionPath 'C:\Program Files\CAU\signatures'
Add-MpPreference -ExclusionPath 'C:\Program Files\CAU\Logs'
Add-MpPreference -ExclusionPath 'C:\ProgramData\CAU\quarantine'
```

## Anti-Tamper & Uninstall Protection

- `trust.LoadConfig` and `trust.CheckFile` validate Windows ownership (`SYSTEM`, `Administrators`, or current process token) and reject NULL DACLs or write/delete/ACL-modify ACEs granted to `Everyone`, `Users`, `Authenticated Users`, `Guests`, or `Anonymous`.
- MSI uninstall protection (password-gated uninstall) is **not** implemented at the MSI layer without a kernel/minifilter guard; restrict uninstall rights via standard Windows UAC / GPO / Intune administrative privilege controls.
- For baseline integrity verification, pin the Ed25519/hybrid public key and record a manifest under `%ProgramFiles%\CAU\`.

## Winget & Scoop Drafts

`winget/s-b-repo.CAU.yaml` and `scoop/cau.json` are **unsubmitted templates** with `REPLACE_WITH_*` placeholders. Publish them only after a tagged, signed release exists with stable HTTPS URLs and SHA-256 digests.
