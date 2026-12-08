#Requires -Version 5.1
<#
.SYNOPSIS
    Automated Windows remote CAU agent deployment connecting to a separate
    Zero-Trust Post-Quantum Management Dashboard over LAN, Internet, or Cloudflare Tunnel.
.EXAMPLE
    .\deploy-agent.ps1 -Target "https://cau-dash.example.com" -PubKey ".\dashboard.pub" -Transport "https"
#>
param(
    [Parameter(Mandatory = $true)]
    [string]$Target,

    [Parameter(Mandatory = $true)]
    [string]$PubKey,

    [string]$PubKeySha256 = "",
    [ValidateSet("icmp", "icmp6", "udp", "https")]
    [string]$Transport = "https",
    [int]$Channels = 4,
    [string]$CauBinary = ".\cau.exe",
    [string]$InstallDir = "C:\ProgramData\CAU\Agent",
    [switch]$InstallTask
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path $PubKey)) {
    throw "Public key file not found: $PubKey"
}
if (-not (Test-Path $CauBinary)) {
    throw "CAU binary not found: $CauBinary"
}

if ($PubKeySha256 -ne "") {
    $actual = (Get-FileHash -Algorithm SHA256 -Path $PubKey).Hash.ToLowerInvariant()
    if ($actual -ne $PubKeySha256.ToLowerInvariant()) {
        throw "dashboard.pub SHA-256 mismatch! expected=$PubKeySha256 got=$actual"
    }
    Write-Host "[OK] Verified dashboard.pub SHA-256 fingerprint ($actual)"
}

Write-Host "[*] Sending 4-packet QUIC-FEC quantum-encrypted smoke alert -> $Target ($Transport, $Channels channels)..."
$msg = (@{ event = "agent.onboard"; host = $env:COMPUTERNAME; os = "windows"; transport = $Transport } | ConvertTo-Json -Compress)
& $CauBinary pq-icmp send --target $Target --pubkey $PubKey --transport $Transport --channels $Channels --message $msg
if ($LASTEXITCODE -ne 0) {
    throw "Smoke alert failed with exit code $LASTEXITCODE"
}

if ($InstallTask) {
    New-Item -ItemType Directory -Force -Path $InstallDir | Out-Null
    Copy-Item -Force $CauBinary (Join-Path $InstallDir "cau.exe")
    Copy-Item -Force $PubKey (Join-Path $InstallDir "dashboard.pub")

    $exe = Join-Path $InstallDir "cau.exe"
    $pub = Join-Path $InstallDir "dashboard.pub"
    $args = "defend --pq-icmp-target `"$Target`" --pq-icmp-pubkey `"$pub`" --pq-icmp-transport $Transport --pq-icmp-channels $Channels"
    $action = New-ScheduledTaskAction -Execute $exe -Argument $args
    $trigger = New-ScheduledTaskTrigger -AtStartup
    $principal = New-ScheduledTaskPrincipal -UserId "SYSTEM" -LogonType ServiceAccount -RunLevel Highest
    Register-ScheduledTask -TaskName "CAU-PQ-Agent" -Action $action -Trigger $trigger -Principal $principal -Force | Out-Null
    Start-ScheduledTask -TaskName "CAU-PQ-Agent"
    Write-Host "[OK] Installed and started Windows task 'CAU-PQ-Agent' -> $Target"
} else {
    Write-Host "[OK] Connectivity verified. Run agent with:"
    Write-Host "     $CauBinary defend --pq-icmp-target $Target --pq-icmp-pubkey $PubKey --pq-icmp-transport $Transport --pq-icmp-channels $Channels"
}
