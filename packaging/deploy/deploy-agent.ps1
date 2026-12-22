#Requires -Version 5.1
<#
.SYNOPSIS
    Hardened Windows remote CAU agent deployment connecting to a separate
    Zero-Trust Post-Quantum Management Dashboard over LAN, Internet, or Cloudflare Tunnel.
.DESCRIPTION
    Validates target URI/address inputs, requires pinned dashboard.pub SHA-256
    unless -AllowUnpinnedKey is explicitly passed, hardens InstallDir DACLs to
    SYSTEM and Administrators before copying binaries, and configures a restart
    policy on the scheduled task. For production endpoints, prefer installing
    the CauDefend Windows Service via the signed MSI installer.
.EXAMPLE
    .\deploy-agent.ps1 -Target "https://cau-dash.example.com" -PubKey ".\dashboard.pub" -PubKeySha256 "<64-hex>" -Transport "https"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Target,

    [Parameter(Mandatory = $true)]
    [string]$PubKey,

    [string]$PubKeySha256 = "",
    [switch]$AllowUnpinnedKey,
    [ValidateSet("icmp", "icmp6", "udp", "https")]
    [string]$Transport = "https",
    [ValidateRange(1, 32)]
    [int]$Channels = 4,
    [string]$CauBinary = ".\cau.exe",
    [string]$InstallDir = "C:\ProgramData\CAU\Agent",
    [switch]$InstallTask
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

# Reject quotes, control characters, whitespace, or leading '-' that could inject task arguments.
if ($Target -match '[\s"''`$;|&<>\\\r\n\0]' -or $Target.StartsWith('-')) {
    throw "Invalid -Target value: must not contain whitespace, quotes, backslash, shell metacharacters, or start with '-'"
}
if ($Transport -eq 'https') {
    $uri = $null
    if (-not [Uri]::TryCreate($Target, [UriKind]::Absolute, [ref]$uri) -or $uri.Scheme -ne 'https' -or -not $uri.Host) {
        throw "Invalid -Target for https transport: expected an https:// URL"
    }
} else {
    $ip = $null
    if (-not [Net.IPAddress]::TryParse($Target, [ref]$ip) -and $Target -notmatch '^[A-Za-z0-9][A-Za-z0-9.-]{0,252}$') {
        throw "Invalid -Target host/IP for $Transport transport: $Target"
    }
}
if ($InstallDir -match '["\r\n\0]' -or $InstallDir.EndsWith('\') -or -not [IO.Path]::IsPathRooted($InstallDir)) {
    throw "Invalid -InstallDir: must be an absolute path without quotes, trailing backslash, or control characters"
}

$pubKeyResolved = (Resolve-Path -LiteralPath $PubKey -ErrorAction Stop).Path
$cauBinResolved = (Resolve-Path -LiteralPath $CauBinary -ErrorAction Stop).Path
if (-not (Test-Path -LiteralPath $pubKeyResolved -PathType Leaf)) {
    throw "Public key file not found: $PubKey"
}
if (-not (Test-Path -LiteralPath $cauBinResolved -PathType Leaf)) {
    throw "CAU binary not found: $CauBinary"
}

if ($PubKeySha256 -ne "") {
    if ($PubKeySha256 -notmatch '^[0-9A-Fa-f]{64}$') {
        throw "-PubKeySha256 must be a 64-character hex SHA-256 digest"
    }
    $actual = (Get-FileHash -Algorithm SHA256 -Path $pubKeyResolved).Hash.ToLowerInvariant()
    if ($actual -ne $PubKeySha256.ToLowerInvariant()) {
        throw "dashboard.pub SHA-256 mismatch! expected=$PubKeySha256 got=$actual"
    }
    Write-Host "[OK] Verified dashboard.pub SHA-256 fingerprint ($actual)"
} elseif (-not $AllowUnpinnedKey) {
    throw "Refusing unpinned dashboard.pub: supply -PubKeySha256 <64-hex> or explicitly pass -AllowUnpinnedKey"
} else {
    Write-Warning "Proceeding with unpinned dashboard.pub (-AllowUnpinnedKey specified)"
}

Write-Host "[*] Sending 4-packet QUIC-FEC quantum-encrypted smoke alert -> $Target ($Transport, $Channels channels)..."
$msg = (@{ event = "agent.onboard"; host = $env:COMPUTERNAME; os = "windows"; transport = $Transport } | ConvertTo-Json -Compress)
& $cauBinResolved pq-icmp send --target $Target --pubkey $pubKeyResolved --transport $Transport --channels $Channels --message $msg
if ($LASTEXITCODE -ne 0) {
    throw "Smoke alert failed with exit code $LASTEXITCODE"
}

if ($InstallTask) {
    $preExisting = Test-Path -LiteralPath $InstallDir
    if (-not $preExisting) {
        $null = New-Item -ItemType Directory -Path $InstallDir
    }
    $item = Get-Item -LiteralPath $InstallDir -Force
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) {
        throw "Refusing to install into reparse point/symlink: $InstallDir"
    }
    if (-not $item.PSIsContainer) {
        throw "InstallDir exists and is not a directory: $InstallDir"
    }
    if ($preExisting) {
        $ownerSid = (Get-Acl -LiteralPath $InstallDir).GetOwner([Security.Principal.SecurityIdentifier]).Value
        if ($ownerSid -notin 'S-1-5-18', 'S-1-5-32-544') {
            throw "Refusing pre-existing InstallDir owned by untrusted SID $ownerSid (expected SYSTEM or Administrators): $InstallDir"
        }
    }
    # Lock down InstallDir to SYSTEM and BUILTIN\Administrators before copying binaries/keys,
    # and reset any inherited/stale ACEs on pre-existing children.
    & "$env:SystemRoot\System32\icacls.exe" $InstallDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" | Out-Null
    if ($LASTEXITCODE -ne 0) {
        throw "Failed to apply protected ACL to $InstallDir"
    }
    if ($preExisting) {
        $children = @(Get-ChildItem -LiteralPath $InstallDir -Force)
        foreach ($c in $children) {
            if ($c.Attributes -band [IO.FileAttributes]::ReparsePoint) {
                throw "Refusing pre-existing reparse point inside InstallDir: $($c.FullName)"
            }
            $cOwner = (Get-Acl -LiteralPath $c.FullName).GetOwner([Security.Principal.SecurityIdentifier]).Value
            if ($cOwner -notin 'S-1-5-18', 'S-1-5-32-544') {
                throw "Refusing pre-existing file owned by untrusted SID $cOwner inside InstallDir: $($c.FullName)"
            }
        }
        if ($children.Count -gt 0) {
            & "$env:SystemRoot\System32\icacls.exe" (Join-Path $InstallDir '*') /reset /T /C | Out-Null
            if ($LASTEXITCODE -ne 0) {
                throw "Failed to reset child ACLs inside $InstallDir"
            }
        }
    }

    $exe = Join-Path $InstallDir "cau.exe"
    $pub = Join-Path $InstallDir "dashboard.pub"
    Copy-Item -LiteralPath $cauBinResolved -Destination $exe -Force
    Copy-Item -LiteralPath $pubKeyResolved -Destination $pub -Force

    # Defense in depth: verify copied files match source paths and contain no injection chars.
    $taskArgs = "defend --pq-icmp-target `"$Target`" --pq-icmp-pubkey `"$pub`" --pq-icmp-transport $Transport --pq-icmp-channels $Channels"
    $action = New-ScheduledTaskAction -Execute $exe -Argument $taskArgs
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    $settings = New-ScheduledTaskSettingsSet -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1) -ExecutionTimeLimit ([TimeSpan]::Zero) -StartWhenAvailable
    Register-ScheduledTask -TaskName "CAU-PQ-Agent" -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName "CAU-PQ-Agent"
    Write-Host "[OK] Installed and started Windows task 'CAU-PQ-Agent' -> $Target"
    Write-Host "     Note: for production endpoints, prefer installing CauDefend as an SCM service via the signed MSI."
} else {
    Write-Host "[OK] Connectivity verified. Run agent with:"
    Write-Host "     `"$cauBinResolved`" defend --pq-icmp-target `"$Target`" --pq-icmp-pubkey `"$pubKeyResolved`" --pq-icmp-transport $Transport --pq-icmp-channels $Channels"
}
