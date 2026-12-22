package persist

import (
	"context"
	"encoding/json"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

const nativeStartupScript = `
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$rows = [Collections.Generic.List[object]]::new()
$gaps = [Collections.Generic.List[string]]::new()
function Add-Row($row) {
    if ($rows.Count -lt 8192) { $rows.Add($row) }
}
foreach ($hive in 'LocalMachine','CurrentUser') {
    foreach ($view in 'Registry64','Registry32') {
        $base = $null
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey($hive, $view)
            foreach ($suffix in 'Run','RunOnce','RunServices','RunServicesOnce') {
                $path = 'SOFTWARE\Microsoft\Windows\CurrentVersion\' + $suffix
                $key = $base.OpenSubKey($path)
                if ($null -eq $key) { continue }
                try {
                    foreach ($name in $key.GetValueNames()) {
                        if ($rows.Count -ge 8192) { break }
                        $value = $key.GetValue($name, $null, 'DoNotExpandEnvironmentNames')
                        if ($value -is [string]) {
                            Add-Row @{ path = "$hive/$view/$suffix/$name"; technique = 'T1547.001'; command = $value }
                        } else { $gaps.Add("$hive/$view/$suffix") }
                    }
                } finally { $key.Dispose() }
            }
        } catch { $gaps.Add("$hive/$view/Run and RunOnce") }
        finally { if ($null -ne $base) { $base.Dispose() } }
    }
}
try {
    $services = @(Get-CimInstance -ClassName Win32_Service -Property Name,PathName | Select-Object -First 8193)
    if ($services.Count -gt 8192) { $gaps.Add('Windows services truncated at 8192') }
    foreach ($svc in $services) {
        if ($rows.Count -ge 8192) { break }
        if ($svc.PathName) {
            Add-Row @{ path = 'SCM/' + $svc.Name; technique = 'T1543.003'; command = $svc.PathName }
        }
    }
} catch { $gaps.Add('Windows services') }
try {
    $tasks = @(Get-ScheduledTask | Select-Object -First 8193)
    if ($tasks.Count -gt 8192) { $gaps.Add('Windows scheduled tasks truncated at 8192') }
    foreach ($task in $tasks) {
        if ($rows.Count -ge 8192) { break }
        foreach ($action in $task.Actions) {
            if ($rows.Count -ge 8192) { break }
            if ($action.Execute) {
                Add-Row @{
                    path = 'Task Scheduler/' + $task.TaskPath + $task.TaskName
                    technique = 'T1053.005'
                    executable = [string]$action.Execute
                    command = ([string]$action.Execute + ' ' + [string]$action.Arguments).Trim()
                }
            }
        }
    }
} catch { $gaps.Add('Windows scheduled tasks') }
$wsh = $null
try { $wsh = New-Object -ComObject WScript.Shell } catch {}
try {
    foreach ($dir in @(
        (Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup'),
        (Join-Path $env:ProgramData 'Microsoft\Windows\Start Menu\Programs\Startup')
    )) {
        if ($dir -and (Test-Path -LiteralPath $dir -PathType Container)) {
            $items = @(Get-ChildItem -LiteralPath $dir -File -ErrorAction Stop | Select-Object -First 257)
            if ($items.Count -gt 256) {
                $gaps.Add("Windows Startup folder truncated at 256: $dir")
                $items = $items | Select-Object -First 256
            }
            foreach ($item in $items) {
                if ($rows.Count -ge 8192) { break }
                if ($item.Name -ieq 'desktop.ini') { continue }
                $exe = $item.FullName
                $cmd = $item.FullName
                if ($wsh -and $item.Extension -ieq '.lnk') {
                    try {
                        $sc = $wsh.CreateShortcut($item.FullName)
                        if ($sc.TargetPath) {
                            $exe = [string]$sc.TargetPath
                            $cmd = ([string]$sc.TargetPath + ' ' + [string]$sc.Arguments).Trim()
                        }
                    } catch { $gaps.Add("Startup shortcut target unreadable: $($item.Name)") }
                }
                Add-Row @{ path = $item.FullName; technique = 'T1547.001'; executable = $exe; command = $cmd }
            }
        }
    }
} catch { $gaps.Add('Windows Startup folders') }
finally { if ($null -ne $wsh) { [void][Runtime.InteropServices.Marshal]::ReleaseComObject($wsh) } }
try {
    $wlBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $wl = $wlBase.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon')
        if ($null -ne $wl) {
            try {
                foreach ($valName in 'Shell','Userinit') {
                    $val = $wl.GetValue($valName, $null, 'DoNotExpandEnvironmentNames')
                    if ($val -is [string] -and $val.Trim() -ne '') {
                        Add-Row @{ path = "LocalMachine/Winlogon/$valName"; technique = 'T1547.004'; command = $val }
                    }
                }
            } finally { $wl.Dispose() }
        }
    } finally { $wlBase.Dispose() }
} catch { $gaps.Add('Windows Winlogon') }
try {
    $ifeoBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $ifeo = $ifeoBase.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')
        if ($null -ne $ifeo) {
            try {
                $names = @($ifeo.GetSubKeyNames())
                if ($names.Count -gt 1024) {
                    $gaps.Add('Windows IFEO Debugger truncated at 1024')
                    $names = $names | Select-Object -First 1024
                }
                foreach ($subName in $names) {
                    if ($rows.Count -ge 8192) { break }
                    $sub = $ifeo.OpenSubKey($subName)
                    if ($null -eq $sub) { continue }
                    try {
                        $dbg = $sub.GetValue('Debugger', $null, 'DoNotExpandEnvironmentNames')
                        if ($dbg -is [string] -and $dbg.Trim() -ne '') {
                            Add-Row @{ path = "IFEO/$subName/Debugger"; technique = 'T1546.012'; command = $dbg }
                        }
                    } finally { $sub.Dispose() }
                }
            } finally { $ifeo.Dispose() }
        }
    } finally { $ifeoBase.Dispose() }
} catch { $gaps.Add('Windows IFEO Debugger') }
try {
    $speBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $spe = $speBase.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit')
        if ($null -ne $spe) {
            try {
                $names = @($spe.GetSubKeyNames())
                if ($names.Count -gt 1024) {
                    $gaps.Add('Windows SilentProcessExit truncated at 1024')
                    $names = $names | Select-Object -First 1024
                }
                foreach ($subName in $names) {
                    if ($rows.Count -ge 8192) { break }
                    $sub = $spe.OpenSubKey($subName)
                    if ($null -eq $sub) { continue }
                    try {
                        $mon = $sub.GetValue('MonitorProcess', $null, 'DoNotExpandEnvironmentNames')
                        if ($mon -is [string] -and $mon.Trim() -ne '') {
                            Add-Row @{ path = "SilentProcessExit/$subName/MonitorProcess"; technique = 'T1546.012'; command = $mon }
                        }
                    } finally { $sub.Dispose() }
                }
            } finally { $spe.Dispose() }
        }
    } finally { $speBase.Dispose() }
} catch { $gaps.Add('Windows SilentProcessExit') }
try {
    $wmiCmd = @(Get-CimInstance -Namespace root\subscription -ClassName CommandLineEventConsumer -ErrorAction Stop | Select-Object -First 257)
    if ($wmiCmd.Count -gt 256) {
        $gaps.Add('Windows WMI CommandLineEventConsumer truncated at 256')
        $wmiCmd = $wmiCmd | Select-Object -First 256
    }
    foreach ($c in $wmiCmd) {
        if ($rows.Count -ge 8192) { break }
        if ($c.CommandLineTemplate -or $c.ExecutablePath) {
            $cmd = ([string]$c.ExecutablePath + ' ' + [string]$c.CommandLineTemplate).Trim()
            Add-Row @{ path = 'WMI/CommandLineEventConsumer/' + $c.Name; technique = 'T1546.003'; executable = [string]$c.ExecutablePath; command = $cmd }
        }
    }
} catch { $gaps.Add('Windows WMI CommandLineEventConsumer') }
try {
    $wmiScript = @(Get-CimInstance -Namespace root\subscription -ClassName ActiveScriptEventConsumer -ErrorAction Stop | Select-Object -First 257)
    if ($wmiScript.Count -gt 256) {
        $gaps.Add('Windows WMI ActiveScriptEventConsumer truncated at 256')
        $wmiScript = $wmiScript | Select-Object -First 256
    }
    foreach ($c in $wmiScript) {
        if ($rows.Count -ge 8192) { break }
        $cmd = ([string]$c.ScriptFileName + ' ' + [string]$c.ScriptText).Trim()
        if ($cmd) {
            Add-Row @{ path = 'WMI/ActiveScriptEventConsumer/' + $c.Name; technique = 'T1546.003'; executable = [string]$c.ScriptFileName; command = $cmd }
        }
    }
} catch { $gaps.Add('Windows WMI ActiveScriptEventConsumer') }
try {
    foreach ($view in 'Registry64','Registry32') {
        $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        try {
            $as = $base.OpenSubKey('SOFTWARE\Microsoft\Active Setup\Installed Components')
            if ($null -ne $as) {
                try {
                    $asNames = @($as.GetSubKeyNames())
                    if ($asNames.Count -gt 512) {
                        $gaps.Add("Windows ActiveSetup $view truncated at 512")
                        $asNames = $asNames | Select-Object -First 512
                    }
                    foreach ($subName in $asNames) {
                        $sub = $as.OpenSubKey($subName)
                        if ($null -eq $sub) { continue }
                        try {
                            $stub = $sub.GetValue('StubPath', $null, 'DoNotExpandEnvironmentNames')
                            if ($stub -is [string] -and $stub.Trim() -ne '') {
                                Add-Row @{ path = "ActiveSetup/$view/$subName/StubPath"; technique = 'T1547.014'; command = $stub }
                            }
                        } finally { $sub.Dispose() }
                    }
                } finally { $as.Dispose() }
            }
            $win = $base.OpenSubKey('SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows')
            if ($null -ne $win) {
                try {
                    $appInit = $win.GetValue('AppInit_DLLs', $null, 'DoNotExpandEnvironmentNames')
                    if ($appInit -is [string] -and $appInit.Trim() -ne '') {
                        Add-Row @{ path = "LocalMachine/$view/AppInit_DLLs"; technique = 'T1546.010'; command = $appInit }
                    }
                } finally { $win.Dispose() }
            }
        } finally { $base.Dispose() }
    }
} catch { $gaps.Add('Windows ActiveSetup and AppInit_DLLs') }
try {
    $lm64 = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    try {
        $lsa = $lm64.OpenSubKey('SYSTEM\CurrentControlSet\Control\Lsa')
        if ($null -ne $lsa) {
            try {
                foreach ($v in 'Authentication Packages','Notification Packages','Security Packages') {
                    $val = $lsa.GetValue($v, $null)
                    if ($val -is [string[]]) {
                        foreach ($item in $val) {
                            if ($item -and $item -notmatch '^(msv1_0|scecli|wdigest|kerberos|tspkg|pku2u|schannel|negoexts|cloudap)$') {
                                Add-Row @{ path = "LSA/$v"; technique = 'T1547.002'; command = [string]$item }
                            }
                        }
                    }
                }
            } finally { $lsa.Dispose() }
        }
        $sm = $lm64.OpenSubKey('SYSTEM\CurrentControlSet\Control\Session Manager')
        if ($null -ne $sm) {
            try {
                $be = $sm.GetValue('BootExecute', $null)
                if ($be -is [string[]]) {
                    foreach ($item in $be) {
                        if ($item -and $item -ne 'autocheck autochk *') {
                            Add-Row @{ path = 'SessionManager/BootExecute'; technique = 'T1547.014'; command = [string]$item }
                        }
                    }
                }
                $ac = $sm.OpenSubKey('AppCertDlls')
                if ($null -ne $ac) {
                    try {
                        foreach ($n in $ac.GetValueNames()) {
                            $val = $ac.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
                            if ($val -is [string] -and $val.Trim() -ne '') {
                                Add-Row @{ path = "AppCertDlls/$n"; technique = 'T1546.009'; command = $val }
                            }
                        }
                    } finally { $ac.Dispose() }
                }
            } finally { $sm.Dispose() }
        }
        $netsh = $lm64.OpenSubKey('SOFTWARE\Microsoft\NetSh')
        if ($null -ne $netsh) {
            try {
                foreach ($n in $netsh.GetValueNames()) {
                    $val = $netsh.GetValue($n, $null, 'DoNotExpandEnvironmentNames')
                    if ($val -is [string] -and $val.Trim() -ne '') {
                        Add-Row @{ path = "NetSh/$n"; technique = 'T1546.007'; command = $val }
                    }
                }
            } finally { $netsh.Dispose() }
        }
        $pm = $lm64.OpenSubKey('SYSTEM\CurrentControlSet\Control\Print\Monitors')
        if ($null -ne $pm) {
            try {
                $pmNames = @($pm.GetSubKeyNames())
                if ($pmNames.Count -gt 256) {
                    $gaps.Add('Windows PrintMonitors truncated at 256')
                    $pmNames = $pmNames | Select-Object -First 256
                }
                foreach ($subName in $pmNames) {
                    $sub = $pm.OpenSubKey($subName)
                    if ($null -eq $sub) { continue }
                    try {
                        $drv = $sub.GetValue('Driver', $null, 'DoNotExpandEnvironmentNames')
                        if ($drv -is [string] -and $drv.Trim() -ne '') {
                            Add-Row @{ path = "PrintMonitors/$subName"; technique = 'T1547.010'; command = $drv }
                        }
                    } finally { $sub.Dispose() }
                }
            } finally { $pm.Dispose() }
        }
    } finally { $lm64.Dispose() }
} catch { $gaps.Add('Windows LSA/BootExecute/AppCert/NetSh/PrintMonitors') }
try {
    $clsidBase = [Microsoft.Win32.RegistryKey]::OpenBaseKey('CurrentUser', 'Registry64')
    try {
        $clsid = $clsidBase.OpenSubKey('SOFTWARE\Classes\CLSID')
        if ($null -ne $clsid) {
            try {
                $clsids = @($clsid.GetSubKeyNames())
                if ($clsids.Count -gt 1024) {
                    $gaps.Add('Windows HKCU CLSID truncated at 1024')
                    $clsids = $clsids | Select-Object -First 1024
                }
                foreach ($id in $clsids) {
                    if ($rows.Count -ge 8192) { break }
                    $inproc = $clsid.OpenSubKey("$id\InprocServer32")
                    if ($null -eq $inproc) { continue }
                    try {
                        $dll = $inproc.GetValue('', $null, 'DoNotExpandEnvironmentNames')
                        if ($dll -is [string] -and $dll.Trim() -ne '') {
                            Add-Row @{ path = "HKCU/CLSID/$id/InprocServer32"; technique = 'T1546.015'; executable = $dll; command = $dll }
                        }
                    } finally { $inproc.Dispose() }
                }
            } finally { $clsid.Dispose() }
        }
    } finally { $clsidBase.Dispose() }
} catch { $gaps.Add('Windows HKCU CLSID hijacking') }
try {
    $psProfiles = @(
        (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\profile.ps1'),
        (Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\Microsoft.PowerShell_profile.ps1')
    )
    if ($env:USERPROFILE) {
        $psProfiles += (Join-Path $env:USERPROFILE 'Documents\WindowsPowerShell\profile.ps1')
        $psProfiles += (Join-Path $env:USERPROFILE 'Documents\WindowsPowerShell\Microsoft.PowerShell_profile.ps1')
        $psProfiles += (Join-Path $env:USERPROFILE 'Documents\PowerShell\Microsoft.PowerShell_profile.ps1')
    }
    foreach ($pf in $psProfiles) {
        if ($pf -and (Test-Path -LiteralPath $pf -PathType Leaf)) {
            Add-Row @{ path = "PowerShellProfile/$pf"; technique = 'T1546.013'; executable = $pf; command = $pf }
        }
    }
} catch { $gaps.Add('Windows PowerShell profiles') }
if ($rows.Count -ge 8192) { $gaps.Add('native startup record limit') }
[Console]::WriteLine((ConvertTo-Json -InputObject @{ rows = @($rows.ToArray()); incomplete = @($gaps.ToArray()) } -Depth 4 -Compress))
`

func readNativeStartup(ctx context.Context) startupSnapshot {
	result := startupSnapshot{source: "windows-registry-and-services"}
	out, warned, err := nativecmd.PowerShell(ctx, nativeStartupScript)
	var raw struct {
		Rows       []nativeStartup `json:"rows"`
		Incomplete []string        `json:"incomplete"`
	}
	if err != nil || json.Unmarshal(out, &raw) != nil {
		result.incomplete = []string{"Windows startup query"}
		return result
	}
	result.entries = raw.Rows[:min(len(raw.Rows), nativeStartupLimit)]
	result.incomplete = raw.Incomplete
	if warned || len(raw.Rows) > nativeStartupLimit {
		result.incomplete = append(result.incomplete, "Windows startup query")
	}
	return result
}
