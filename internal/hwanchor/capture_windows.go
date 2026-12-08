//go:build windows

package hwanchor

import (
	"context"
	"fmt"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

const windowsHWScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$dmi = @{}
try {
    $csp = Get-CimInstance -ClassName Win32_ComputerSystemProduct
    if ($csp) {
        $dmi['sys_vendor'] = [string]$csp.Vendor
        $dmi['product_name'] = [string]$csp.Name
        $dmi['product_uuid'] = [string]$csp.UUID
        $dmi['product_serial'] = [string]$csp.IdentifyingNumber
    }
} catch {}
try {
    $bb = Get-CimInstance -ClassName Win32_BaseBoard
    if ($bb) {
        $dmi['board_vendor'] = [string]$bb.Manufacturer
        $dmi['board_name'] = [string]$bb.Product
        $dmi['board_serial'] = [string]$bb.SerialNumber
    }
} catch {}
try {
    $enc = Get-CimInstance -ClassName Win32_SystemEnclosure
    if ($enc) { $dmi['chassis_serial'] = [string]$enc.SerialNumber }
} catch {}
try {
    $bios = Get-CimInstance -ClassName Win32_BIOS
    if ($bios) {
        $dmi['bios_vendor'] = [string]$bios.Manufacturer
        $dmi['bios_version'] = [string]$bios.SMBIOSBIOSVersion
        if ($bios.ReleaseDate) { $dmi['bios_date'] = $bios.ReleaseDate.ToString('yyyy-MM-dd') }
    }
} catch {}
$nics = @()
try {
    $nics = @(Get-CimInstance -ClassName Win32_NetworkAdapter | Where-Object { $_.MACAddress } | ForEach-Object {
        @{ name = [string]$_.NetConnectionID; mac = [string]$_.MACAddress; physical = [bool]$_.PhysicalAdapter }
    })
} catch {}
$tpm = @{ present = $false; ready = $false; version = ''; error = '' }
try {
    $t = Get-Tpm
    if ($t) {
        $tpm.present = [bool]$t.TpmPresent
        $tpm.ready = [bool]$t.TpmReady
    }
    $wt = Get-CimInstance -Namespace root\cimv2\Security\MicrosoftTpm -ClassName Win32_Tpm -ErrorAction SilentlyContinue
    if ($wt -and $wt.SpecVersion) { $tpm.version = ([string]$wt.SpecVersion).Split(',')[0].Trim() }
} catch {
    $tpm.error = 'TPM status requires elevated access'
}
[Console]::WriteLine((ConvertTo-Json -InputObject @{ dmi = $dmi; nics = $nics; tpm = $tpm } -Depth 4 -Compress))
`

func captureNative(opts Options) (*Snapshot, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second) // audit:ok bounded hardware identity query
	defer cancel()
	out, _, err := nativecmd.PowerShell(ctx, windowsHWScript)
	if err != nil {
		return nil, true, fmt.Errorf("hwanchor: Windows WMI query failed: %w", err)
	}
	snap, err := parseWindowsHardware(out, opts.Now)
	if err != nil {
		return nil, true, fmt.Errorf("hwanchor: parse Windows hardware identity: %w", err)
	}
	return snap, true, nil
}
