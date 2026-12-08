package tradecraft

// Living Off The Land catalogues from lolol.farm beyond LOLBAS/GTFOBins/LOLC2:
//
//   - LOOBins (loobins.io): macOS native binaries abused for execution,
//     Gatekeeper/TCC defense evasion, and Keychain credential theft.
//   - LOLRMM (lolrmm.io): legitimate Remote Monitoring & Management agents
//     weaponized via silent unattended installs or RMM relay channels.
//   - HijackLibs (hijacklibs.net): DLL search-order hijacking / sideloading
//     of well-known signed-binary DLL targets and proxy export forwarders.
//   - LOLESXi (lolesxi-project.github.io): VMware ESXi native utilities used
//     by ESXi ransomware and hypervisor post-exploitation tooling.
//   - LOLAD (lolad-project.github.io): Active Directory native commands and
//     ADCS / NTDS / DNS-DLL / DCSync abuse patterns.
//
// Scoring follows the catalog rule: behaviours with no benign explanation
// convict alone (>= 8); naming an RMM relay domain or a hijackable DLL
// corroborates (< 8) so IT docs and normal scripts stay quiet.

const (
	classLOOBinExec       = "tradecraft.loobins.execution"
	classLOOBinEvasion    = "tradecraft.loobins.defense-evasion"
	classLOOBinCreds      = "tradecraft.loobins.keychain-theft"
	classLOLRMMUnattended = "tradecraft.lolrmm.unattended-install"
	classLOLRMMHost       = "tradecraft.lolrmm.relay-channel"
	classHijackLib        = "tradecraft.hijacklibs.dll-sideload"
	classLOLESXi          = "tradecraft.lolesxi.hypervisor-abuse"
	classLOLAD            = "tradecraft.lolad.directory-abuse"
)

func init() {
	catalog[classLOOBinExec] = catalogEntry{8, "T1059", "a macOS native binary (LOOBins) executes a shell/JXA payload, installs hidden accounts, or phishes credentials"}
	catalog[classLOOBinEvasion] = catalogEntry{8, "T1562.001", "a macOS native utility (LOOBins) disables Gatekeeper, strips quarantine attributes, clears logs, or tampers with TCC"}
	catalog[classLOOBinCreds] = catalogEntry{8, "T1555", "macOS security(1) dumps or extracts passwords from the Keychain (LOOBins)"}
	catalog[classLOLRMMUnattended] = catalogEntry{8, "T1219", "a Remote Monitoring and Management tool (LOLRMM) is silently installed or configured with an unattended password"}
	catalog[classLOLRMMHost] = catalogEntry{4, "T1219", "script references a Remote Monitoring and Management (LOLRMM) relay or download domain"}
	catalog[classHijackLib] = catalogEntry{6, "T1574", "script or source stages a classic HijackLibs DLL sideloading target or proxy export forwarder"}
	catalog[classLOLESXi] = catalogEntry{8, "T1490", "VMware ESXi administrative commands (LOLESXi) kill VMs, disable the hypervisor firewall, or target /vmfs/volumes"}
	catalog[classLOLAD] = catalogEntry{8, "T1003", "Active Directory living-off-the-land abuse (LOLAD): NTDS.dit IFM dump, DNS Server DLL hijack, Kerberoasting, or ADCS/DCSync"}

	vectors = append(vectors, lololFarmVectors...)
}

var lololFarmVectors = []vector{
	// ── LOOBins (loobins.io — macOS Living Off The Orchard) ──
	v(classLOOBinExec, "osascript", `\bosascript\b[^\n]{0,160}(?:do\s+shell\s+script|-l\s+JavaScript[^\n]{0,120}(?:doShellScript|NSTask|ObjC\.import)|display\s+dialog[^\n]{0,120}with\s+hidden\s+answer)`),
	v(classLOOBinExec, "osacompile", `\bosacompile\b[^\n]{0,120}-e\b[^\n]{0,120}do\s+shell\s+script`),
	v(classLOOBinExec, "dscl", `\bdscl\b[^\n]{0,80}\.\s+-create\s+/Users/[^\n]{0,120}(?:IsHidden\s+1|UniqueID\s+[1-4]\d\d\b|PrimaryGroupID\s+80\b)|\bdscl\b[^\n]{0,80}\.\s+-append\s+/Groups/admin\s+GroupMembership\b`),
	v(classLOOBinExec, "launchctl", `\blaunchctl\b[^\n]{0,80}(?:load\s+-w|bootstrap\s+(?:system|gui/\d+))\s+['"]?(?:/tmp/|/private/tmp/|/var/tmp/)`),
	v(classLOOBinExec, "tclsh", `\btclsh\b[^\n]{0,80}exec\s+/bin/(?:ba|z)?sh\b`),
	v(classLOOBinExec, "nscurl", `\bnscurl\b[^\n]{0,120}https?://[^\n]{0,120}\|\s*(?:ba|z)?sh\b`),

	v(classLOOBinEvasion, "spctl", `\bspctl\b[^\n]{0,40}--master-disable\b|\bspctl\b[^\n]{0,40}--global-disable\b`),
	v(classLOOBinEvasion, "com.apple.quarantine", `\bxattr\b[^\n]{0,80}-(?:d|dr|rd)\s+com\.apple\.quarantine\b`),
	v(classLOOBinEvasion, "tccutil", `\btccutil\b[^\n]{0,40}\breset\s+(?:All|SystemPolicyAllFiles|ScreenCapture|Accessibility|AppleEvents)\b`),
	v(classLOOBinEvasion, "tcc.db", `\bsqlite3\b[^\n]{0,160}TCC\.db[^\n]{0,160}(?:INSERT\s+(?:OR\s+REPLACE\s+)?INTO\s+access|UPDATE\s+access)`),
	v(classLOOBinEvasion, "csrutil", `\bcsrutil\b[^\n]{0,30}\bdisable\b`),
	v(classLOOBinEvasion, "log", `\blog\b[^\n]{0,30}\berase\s+--all\b`),

	v(classLOOBinCreds, "security", `\bsecurity\b[^\n]{0,120}(?:dump-keychain\s+-d|find-generic-password[^\n]{0,80}\s-w\b|find-internet-password[^\n]{0,80}\s-w\b|export\s+-k[^\n]{0,80}login\.keychain)`),

	// ── LOLRMM (lolrmm.io — Remote Monitoring & Management abuse) ──
	v(classLOLRMMUnattended, "anydesk", `\banydesk(?:\.exe)?\b[^\n]{0,140}(?:--set-password|--install\b[^\n]{0,80}--silent|--with-password)`),
	v(classLOLRMMUnattended, "rustdesk", `\brustdesk(?:\.exe)?\b[^\n]{0,140}(?:--password\b|--silent-install\b|--config\b)`),
	v(classLOLRMMUnattended, "screenconnect", `\bScreenConnect\.ClientSetup(?:\.msi|\.exe)?\b[^\n]{0,140}(?:/qn|/quiet|--silent|\?e=Access&y=Guest)`),
	v(classLOLRMMUnattended, "meshagent", `\bmeshagent(?:64|32)?(?:\.exe)?\b[^\n]{0,120}(?:-fullinstall|-install\b|--meshid=)`),
	v(classLOLRMMUnattended, "tacticalagent", `\btacticalagent(?:\.exe)?\b[^\n]{0,140}(?:-m\s+install|--auth\b|--api\b)`),
	v(classLOLRMMUnattended, "teamviewer", `\bTeamViewer(?:_Host|_Setup)?(?:\.exe)?\b[^\n]{0,140}(?:/S\b[^\n]{0,80}--(?:apitoken|assignmentid)|--grant-easy-access)`),
	v(classLOLRMMUnattended, "streamer", `\b(?:Splashtop_Streamer|SRStreamer)(?:\.exe|\.msi)?\b[^\n]{0,140}(?:prevercheck|/s\b[^\n]{0,60}dcode=)`),
	v(classLOLRMMUnattended, "atera", `\bAteraAgent(?:\.msi)?\b[^\n]{0,140}(?:/qn|/quiet)[^\n]{0,100}INTEGRATORLOGIN=`),
	v(classLOLRMMUnattended, "action1", `\baction1_agent[^\n]{0,140}(?:/qn|/quiet|/silent)`),
	v(classLOLRMMUnattended, "dwagent", `\bdwagent(?:\.exe)?\b[^\n]{0,120}-silent\b[^\n]{0,80}key=`),
	v(classLOLRMMUnattended, "remote access", `\bRemote\s+Access-windows[^\n]{0,80}\.exe\b[^\n]{0,80}/S\b|\bJWrapper-Remote\s+Access\b`),
	v(classLOLRMMUnattended, "syncro", `\bSyncroSetup(?:\.exe|\.msi)?\b[^\n]{0,140}(?:--console|--customerid|/qn)`),
	v(classLOLRMMUnattended, "ninja", `\bNinjaOneAgent[^\n]{0,120}(?:/qn|/quiet)`),

	// LOLRMM relay/download domains (corroborating score 4)
	v(classLOLRMMHost, "screenconnect.com", `\b[\w.-]+\.screenconnect\.com\b`),
	v(classLOLRMMHost, "anydesk.com", `\b(?:download|relay-[\w-]+|boot\.net)\.anydesk\.com\b`),
	v(classLOLRMMHost, "splashtop.com", `\b[\w.-]+\.relay\.splashtop\.com\b|\bst-v\d+\.splashtop\.com\b`),
	v(classLOLRMMHost, "meshcentral", `\b[\w.-]+\.meshcentral\.com\b`),
	v(classLOLRMMHost, "atera.com", `\b(?:app|agent-api|ps)\.atera\.com\b`),
	v(classLOLRMMHost, "ninja", `\b[\w.-]+\.(?:ninjarmm\.com|ninjaone\.com)/agent`),
	v(classLOLRMMHost, "syncromsp", `\b[\w.-]+\.syncromsp\.com\b`),
	v(classLOLRMMHost, "dwservice.net", `\b[\w.-]+\.dwservice\.net\b`),
	v(classLOLRMMHost, "zohoassist", `\bassist\.zoho\.(?:com|eu|in)\b`),
	v(classLOLRMMHost, "action1.com", `\bapp\.action1\.com/agent/`),
	v(classLOLRMMHost, "superops", `\b[\w.-]+\.superops(?:alpha)?\.(?:ai|com)\b`),
	v(classLOLRMMHost, "fleetdeck", `\b[\w.-]+\.fleetdeck\.io\b`),
	v(classLOLRMMHost, "ultraviewer", `\b[\w.-]+\.ultraviewer\.net\b`),
	v(classLOLRMMHost, "supremocontrol", `\b[\w.-]+\.supremocontrol\.com\b`),
	v(classLOLRMMHost, "centrastage", `\b[\w.-]+\.centrastage\.net\b`),
	v(classLOLRMMHost, "kaseya", `\b[\w.-]+\.kaseya\.net\b`),

	// ── HijackLibs (hijacklibs.net — DLL sideloading & proxy forwarding) ──
	v(classHijackLib, "export:", `#pragma\s+comment\s*\(\s*linker\s*,\s*["']/export:\w+=\s*[\w\\/.:-]+(?:version|winmm|dbghelp|cryptbase|propsys|msimg32|dwmapi|uxtheme|wtsapi32|userenv|secur32|netutils|profapi|sspicli|dxgi|d3d11|mpclient|wlbsctrl|goopdate|amsi)`),
	v(classHijackLib, ".dll", `(?:Copy-Item|xcopy|copy\s+/y|cp\s+|Out-File|WriteAllBytes|DownloadFile)[^\n]{0,160}\b(?:version|winmm|dbghelp|cryptbase|propsys|msimg32|dwmapi|uxtheme|wtsapi32|userenv|secur32|profapi|sspicli|mpclient|wlbsctrl|goopdate|libvlc|edputil)\.dll\b`),

	// ── LOLESXi (lolesxi-project.github.io — VMware ESXi ransomware/post-ex) ──
	v(classLOLESXi, "esxcli", `\besxcli\b[^\n]{0,120}(?:vm\s+process\s+kill\b[^\n]{0,60}--type=(?:force|hard|soft)|network\s+firewall\s+set\b[^\n]{0,40}--enabled\s+false|software\s+acceptance\s+set\b[^\n]{0,40}CommunitySupported|system\s+settings\s+encryption)`),
	v(classLOLESXi, "vim-cmd", `\bvim-cmd\b[^\n]{0,100}vmsvc/power\.(?:off|shutdown)\b`),
	v(classLOLESXi, "/vmfs/volumes", `/vmfs/volumes/[^\n]{0,160}(?:\.(?:vmdk|vmem|vswp|vmsd|vmx)\b[^\n]{0,100}(?:openssl|gpg|encrypt|rm\s+-rf|dd\s+if=)|--encrypt\b)`),
	v(classLOLESXi, "local.sh", `/etc/rc\.local\.d/local\.sh`, `(?:>>|>\s|tee\b|cat\s+<<|chmod\s+\+x)`).within(sameUnit),

	// ── LOLAD (lolad-project.github.io — Active Directory abuse) ──
	v(classLOLAD, "ntdsutil", `\bntdsutil(?:\.exe)?\b[^\n]{0,160}(?:ac\s+i\s+ntds|activate\s+instance\s+ntds)[^\n]{0,120}\bifm\b`),
	v(classLOLAD, "serverlevelplugindll", `\bdnscmd(?:\.exe)?\b[^\n]{0,140}/config\s+/serverlevelplugindll\b`),
	v(classLOLAD, "setspn", `\bsetspn(?:\.exe)?\b[^\n]{0,80}-T\s+\S+\s+-Q\s+\*/\*`),
	v(classLOLAD, "ds-replication-get-changes-all", `\bDS-Replication-Get-Changes-All\b`),
	v(classLOLAD, "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2", `1131f6ad-9c07-11d1-f79f-00c04fc2dcd2`),
	v(classLOLAD, "adfind", `\badfind(?:\.exe)?\b[^\n]{0,120}-f\s+["']?(?:objectcategory=person|objectcategory=computer|objectclass=trusteddomain|serviceprincipalname=)`),
	v(classLOLAD, "certi", `\b(?:certipy|certify(?:\.exe)?)\b[^\n]{0,120}\breq(?:uest)?\b[^\n]{0,140}(?:-upn\b|/altname:)`, `(?:administrator|domain\s+admins|\b-ca\b|/ca:)`).within(sameUnit),
}
