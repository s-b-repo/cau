// Package attack carries the small slice of MITRE ATT&CK (Enterprise) the
// engine references: technique names and tactics for every id the detection
// content maps to, so reports and the coverage matrix can print a name next
// to an id without a network or a STIX bundle. Ids the catalog does not
// know are still valid; they are rendered without a name.
//
// Names follow ATT&CK v15. The catalog is data, not a claim of coverage:
// the coverage matrix says what is detected, this package only says what an
// id is called.
package attack

import (
	"regexp"
	"sort"
	"strings"
)

// Version is the ATT&CK release the catalog's names follow.
const Version = "15"

// Technique is one ATT&CK technique or sub-technique.
type Technique struct {
	ID      string   `json:"id"`
	Name    string   `json:"name"`
	Tactics []string `json:"tactics,omitempty"`
}

// Tactic names used in the catalog.
const (
	InitialAccess   = "Initial Access"
	Execution       = "Execution"
	Persistence     = "Persistence"
	PrivEsc         = "Privilege Escalation"
	DefenseEvasion  = "Defense Evasion"
	CredAccess      = "Credential Access"
	Discovery       = "Discovery"
	LateralMovement = "Lateral Movement"
	Collection      = "Collection"
	Exfiltration    = "Exfiltration"
	C2              = "Command and Control"
	Impact          = "Impact"
	// ResourceDevelopment is ATT&CK v15's tactic for developing capabilities
	// before the operation (T1583). The catalog's T1583.* rows need it.
	ResourceDevelopment = "Resource Development"
)

var catalog = map[string]Technique{
	"T1003":     {"T1003", "OS Credential Dumping", []string{CredAccess}},
	"T1003.008": {"T1003.008", "OS Credential Dumping: /etc/passwd and /etc/shadow", []string{CredAccess}},
	"T1014":     {"T1014", "Rootkit", []string{DefenseEvasion}},
	"T1027":     {"T1027", "Obfuscated Files or Information", []string{DefenseEvasion}},
	"T1027.002": {"T1027.002", "Obfuscated Files or Information: Software Packing", []string{DefenseEvasion}},
	"T1027.007": {"T1027.007", "Obfuscated Files or Information: Dynamic API Resolution", []string{DefenseEvasion}},
	"T1027.009": {"T1027.009", "Obfuscated Files or Information: Embedded Payloads", []string{DefenseEvasion}},
	"T1027.010": {"T1027.010", "Obfuscated Files or Information: Command Obfuscation", []string{DefenseEvasion}},
	"T1027.013": {"T1027.013", "Obfuscated Files or Information: Encrypted/Encoded File", []string{DefenseEvasion}},
	"T1036":     {"T1036", "Masquerading", []string{DefenseEvasion}},
	"T1036.001": {"T1036.001", "Masquerading: Invalid Code Signature", []string{DefenseEvasion}},
	"T1036.005": {"T1036.005", "Masquerading: Match Legitimate Name or Location", []string{DefenseEvasion}},
	"T1055":     {"T1055", "Process Injection", []string{DefenseEvasion, PrivEsc}},
	"T1055.012": {"T1055.012", "Process Injection: Process Hollowing", []string{DefenseEvasion, PrivEsc}},
	"T1056.001": {"T1056.001", "Input Capture: Keylogging", []string{Collection, CredAccess}},
	"T1057":     {"T1057", "Process Discovery", []string{Discovery}},
	"T1059":     {"T1059", "Command and Scripting Interpreter", []string{Execution}},
	"T1059.006": {"T1059.006", "Command and Scripting Interpreter: Python", []string{Execution}},
	"T1505":     {"T1505", "Server Software Component", []string{Persistence}},
	"T1505.003": {"T1505.003", "Server Software Component: Web Shell", []string{Persistence}},
	"T1550":     {"T1550", "Use Alternate Authentication Material", []string{DefenseEvasion, LateralMovement}},
	"T1552":     {"T1552", "Unsecured Credentials", []string{CredAccess}},
	"T1552.005": {"T1552.005", "Unsecured Credentials: Cloud Instance Metadata API", []string{CredAccess}},
	"T1018":     {"T1018", "Remote System Discovery", []string{Discovery}},
	"T1021":     {"T1021", "Remote Services", []string{LateralMovement}},
	"T1021.003": {"T1021.003", "Remote Services: Distributed Component Object Model", []string{LateralMovement}},
	"T1552.006": {"T1552.006", "Unsecured Credentials: Group Policy Preferences", []string{CredAccess}},
	"T1550.002": {"T1550.002", "Use Alternate Authentication Material: Pass the Hash", []string{DefenseEvasion, LateralMovement}},
	"T1090":     {"T1090", "Proxy", []string{C2}},
	"T1102":     {"T1102", "Web Service", []string{C2}},
	"T1113":     {"T1113", "Screen Capture", []string{Collection}},
	"T1564.003": {"T1564.003", "Hide Artifacts: Hidden Window", []string{DefenseEvasion}},
	"T1564.006": {"T1564.006", "Hide Artifacts: Run Virtual Instance", []string{DefenseEvasion}},
	"T1564.007": {"T1564.007", "Hide Artifacts: VBA Stomping", []string{DefenseEvasion}},
	"T1221":     {"T1221", "Template Injection", []string{DefenseEvasion}},
	"T1554":     {"T1554", "Compromise Host Software Binary", []string{Persistence}},
	"T1059.001": {"T1059.001", "Command and Scripting Interpreter: PowerShell", []string{Execution}},
	"T1059.003": {"T1059.003", "Command and Scripting Interpreter: Windows Command Shell", []string{Execution}},
	"T1059.004": {"T1059.004", "Command and Scripting Interpreter: Unix Shell", []string{Execution}},
	"T1059.005": {"T1059.005", "Command and Scripting Interpreter: Visual Basic", []string{Execution}},
	"T1059.007": {"T1059.007", "Command and Scripting Interpreter: JavaScript", []string{Execution}},
	"T1070.004": {"T1070.004", "Indicator Removal: File Deletion", []string{DefenseEvasion}},
	"T1070.006": {"T1070.006", "Indicator Removal: Timestomp", []string{DefenseEvasion}},
	"T1071":     {"T1071", "Application Layer Protocol", []string{C2}},
	"T1082":     {"T1082", "System Information Discovery", []string{Discovery}},
	"T1087":     {"T1087", "Account Discovery", []string{Discovery}},
	"T1087.002": {"T1087.002", "Account Discovery: Domain Account", []string{Discovery}},
	"T1091":     {"T1091", "Replication Through Removable Media", []string{InitialAccess, LateralMovement}},
	"T1105":     {"T1105", "Ingress Tool Transfer", []string{C2}},
	"T1137":     {"T1137", "Office Application Startup", []string{Persistence}},
	"T1203":     {"T1203", "Exploitation for Client Execution", []string{Execution}},
	"T1204":     {"T1204", "User Execution", []string{Execution}},
	"T1204.001": {"T1204.001", "User Execution: Malicious Link", []string{Execution}},
	"T1204.002": {"T1204.002", "User Execution: Malicious File", []string{Execution}},
	"T1106":     {"T1106", "Native API", []string{Execution}},
	"T1110":     {"T1110", "Brute Force", []string{CredAccess}},
	"T1137.005": {"T1137.005", "Office Application Startup: Outlook Rules", []string{Persistence}},
	"T1187":     {"T1187", "Forced Authentication", []string{CredAccess}},
	"T1134":     {"T1134", "Access Token Manipulation", []string{DefenseEvasion, PrivEsc}},
	"T1140":     {"T1140", "Deobfuscate/Decode Files or Information", []string{DefenseEvasion}},
	"T1218":     {"T1218", "System Binary Proxy Execution", []string{DefenseEvasion}},
	"T1219":     {"T1219", "Remote Access Software", []string{C2}},
	"T1486":     {"T1486", "Data Encrypted for Impact", []string{Impact}},
	"T1490":     {"T1490", "Inhibit System Recovery", []string{Impact}},
	"T1497.001": {"T1497.001", "Virtualization/Sandbox Evasion: System Checks", []string{DefenseEvasion, Discovery}},
	"T1497.003": {"T1497.003", "Virtualization/Sandbox Evasion: Time Based Evasion", []string{DefenseEvasion, Discovery}},
	"T1543.003": {"T1543.003", "Create or Modify System Process: Windows Service", []string{Persistence, PrivEsc}},
	"T1547.001": {"T1547.001", "Boot or Logon Autostart Execution: Registry Run Keys / Startup Folder", []string{Persistence, PrivEsc}},
	"T1553.002": {"T1553.002", "Subvert Trust Controls: Code Signing", []string{DefenseEvasion}},
	"T1555":     {"T1555", "Credentials from Password Stores", []string{CredAccess}},
	"T1555.005": {"T1555.005", "Credentials from Password Stores: Password Managers", []string{CredAccess}},
	"T1557":     {"T1557", "Adversary-in-the-Middle", []string{CredAccess, Collection}},
	"T1555.003": {"T1555.003", "Credentials from Password Stores: Credentials from Web Browsers", []string{CredAccess}},
	"T1564.001": {"T1564.001", "Hide Artifacts: Hidden Files and Directories", []string{DefenseEvasion}},
	"T1574":     {"T1574", "Hijack Execution Flow", []string{Persistence, PrivEsc, DefenseEvasion}},
	"T1574.006": {"T1574.006", "Hijack Execution Flow: Dynamic Linker Hijacking", []string{Persistence, PrivEsc, DefenseEvasion}},
	"T1056":     {"T1056", "Input Capture", []string{Collection, CredAccess}},
	"T1070":     {"T1070", "Indicator Removal", []string{DefenseEvasion}},
	"T1497":     {"T1497", "Virtualization/Sandbox Evasion", []string{DefenseEvasion, Discovery}},
	"T1543":     {"T1543", "Create or Modify System Process", []string{Persistence, PrivEsc}},
	"T1547":     {"T1547", "Boot or Logon Autostart Execution", []string{Persistence, PrivEsc}},
	"T1553":     {"T1553", "Subvert Trust Controls", []string{DefenseEvasion}},
	"T1564":     {"T1564", "Hide Artifacts", []string{DefenseEvasion}},
	"T1561":     {"T1561", "Disk Wipe", []string{Impact}},
	"T1561.002": {"T1561.002", "Disk Wipe: Disk Structure Wipe", []string{Impact}},
	"T1583":     {"T1583", "Develop Capabilities", []string{ResourceDevelopment}},
	"T1583.003": {"T1583.003", "Develop Capabilities: Botnet", []string{ResourceDevelopment}},
	"T1620":     {"T1620", "Reflective Code Loading", []string{DefenseEvasion}},
	"T1622":     {"T1622", "Debugger Evasion", []string{DefenseEvasion, Discovery}},

	// Techniques carried by the Linux-package / config / process detectors
	// (linuxpkg, procscan) and the UEFI firmware pass. Grouped here rather than
	// sorted in so the additive block is easy to review. Parent techniques are
	// included so the catalog stays closed under Parent() (see TestCatalogConsistent).
	"T1053":     {"T1053", "Scheduled Task/Job", []string{Execution, Persistence, PrivEsc}},
	"T1098":     {"T1098", "Account Manipulation", []string{Persistence}},
	"T1195":     {"T1195", "Supply Chain Compromise", []string{InitialAccess}},
	"T1190":     {"T1190", "Exploit Public-Facing Application", []string{InitialAccess}},
	"T1090.001": {"T1090.001", "Proxy: Internal Proxy", []string{C2}},
	"T1546.003": {"T1546.003", "Event Triggered Execution: Windows Management Instrumentation Event Subscription", []string{Persistence, PrivEsc}},
	"T1546.008": {"T1546.008", "Event Triggered Execution: Accessibility Features", []string{Persistence, PrivEsc}},
	"T1548.002": {"T1548.002", "Abuse Elevation Control Mechanism: Bypass User Account Control", []string{PrivEsc, DefenseEvasion}},
	"T1562.002": {"T1562.002", "Impair Defenses: Disable Windows Event Logging", []string{DefenseEvasion}},
	"T1222":     {"T1222", "File and Directory Permissions Modification", []string{DefenseEvasion}},
	"T1542":     {"T1542", "Pre-OS Boot", []string{Persistence, DefenseEvasion}},
	"T1546":     {"T1546", "Event Triggered Execution", []string{Persistence, PrivEsc}},
	"T1546.010": {"T1546.010", "Event Triggered Execution: AppInit DLLs", []string{Persistence, PrivEsc}},
	"T1548":     {"T1548", "Abuse Elevation Control Mechanism", []string{PrivEsc, DefenseEvasion}},
	"T1562":     {"T1562", "Impair Defenses", []string{DefenseEvasion}},
	"T1053.003": {"T1053.003", "Scheduled Task/Job: Cron", []string{Execution, Persistence, PrivEsc}},
	"T1098.004": {"T1098.004", "Account Manipulation: SSH Authorized Keys", []string{Persistence}},
	"T1195.002": {"T1195.002", "Supply Chain Compromise: Compromise Software Supply Chain", []string{InitialAccess}},
	"T1222.002": {"T1222.002", "File and Directory Permissions Modification: Linux and Mac", []string{DefenseEvasion}},
	"T1496":     {"T1496", "Resource Hijacking", []string{Impact}},
	"T1542.001": {"T1542.001", "Pre-OS Boot: System Firmware", []string{Persistence, DefenseEvasion}},
	"T1543.002": {"T1543.002", "Create or Modify System Process: Systemd Service", []string{Persistence, PrivEsc}},
	"T1546.004": {"T1546.004", "Event Triggered Execution: Unix Shell Configuration Modification", []string{Persistence, PrivEsc}},
	"T1547.013": {"T1547.013", "Boot or Logon Autostart Execution: XDG Autostart Entries", []string{Persistence, PrivEsc}},
	"T1548.001": {"T1548.001", "Abuse Elevation Control Mechanism: Setuid and Setgid", []string{PrivEsc, DefenseEvasion}},
	"T1548.003": {"T1548.003", "Abuse Elevation Control Mechanism: Sudo and Sudo Caching", []string{PrivEsc, DefenseEvasion}},
	"T1001":     {"T1001", "Data Obfuscation", []string{C2}},
	"T1001.003": {"T1001.003", "Data Obfuscation: Protocol or Service Impersonation", []string{C2}},
	"T1071.004": {"T1071.004", "Application Layer Protocol: DNS", []string{C2}},
	"T1090.004": {"T1090.004", "Proxy: Domain Fronting", []string{C2}},
	"T1095":     {"T1095", "Non-Application Layer Protocol", []string{C2}},
	"T1102.002": {"T1102.002", "Web Service: Bidirectional Communication", []string{C2}},
	"T1556":     {"T1556", "Modify Authentication Process", []string{CredAccess, DefenseEvasion, Persistence}},
	"T1556.003": {"T1556.003", "Modify Authentication Process: Pluggable Authentication Modules", []string{CredAccess, DefenseEvasion, Persistence}},
	"T1562.001": {"T1562.001", "Impair Defenses: Disable or Modify Tools", []string{DefenseEvasion}},
	"T1571":     {"T1571", "Non-Standard Port", []string{C2}},

	// Techniques the coverage expectation declares as not covered: the PLAN
	// Phase 11 rows owned by the sensor or the console, catalogued so the
	// expectation's gap/none rows render with a name and tactics. The catalog
	// is data, not a claim of coverage: the matrix says what is detected, this
	// only says what an id is called.
	"T1008":     {"T1008", "Fallback Channels", []string{C2}},
	"T1037":     {"T1037", "Boot or Logon Initialization Scripts", []string{Persistence, PrivEsc}},
	"T1037.004": {"T1037.004", "Boot or Logon Initialization Scripts: RC Scripts", []string{Persistence, PrivEsc}},
	"T1005":     {"T1005", "Data from Local System", []string{Collection}},
	"T1016":     {"T1016", "System Network Configuration Discovery", []string{Discovery}},
	"T1021.004": {"T1021.004", "Remote Services: SSH", []string{LateralMovement}},
	"T1033":     {"T1033", "System Owner/User Discovery", []string{Discovery}},
	"T1046":     {"T1046", "Network Service Discovery", []string{Discovery}},
	"T1083":     {"T1083", "File and Directory Discovery", []string{Discovery}},
	"T1119":     {"T1119", "Automated Collection", []string{Collection}},
	"T1202":     {"T1202", "Indirect Command Execution", []string{DefenseEvasion}},
	"T1210":     {"T1210", "Exploitation of Remote Services", []string{LateralMovement}},
	"T1485":     {"T1485", "Data Destruction", []string{Impact}},
	"T1489":     {"T1489", "Service Stop", []string{Impact}},
	"T1498":     {"T1498", "Network Denial of Service", []string{Impact}},
	"T1552.001": {"T1552.001", "Unsecured Credentials: Credentials In Files", []string{CredAccess}},
	"T1546.016": {"T1546.016", "Event Triggered Execution: Installer Packages", []string{Persistence, PrivEsc}},
	"T1573":     {"T1573", "Encrypted Channel", []string{C2}},
	"T1573.002": {"T1573.002", "Encrypted Channel: Asymmetric Cryptography", []string{C2}},
	"T1041":     {"T1041", "Exfiltration Over C2 Channel", []string{Exfiltration}},
	"T1048":     {"T1048", "Exfiltration Over Alternative Protocol", []string{Exfiltration}},
	"T1048.003": {"T1048.003", "Exfiltration Over Alternative Protocol: Exfiltration Over Unencrypted Non-C2 Protocol", []string{Exfiltration}},
	"T1110.001": {"T1110.001", "Brute Force: Password Guessing", []string{CredAccess}},
	"T1110.003": {"T1110.003", "Brute Force: Password Spraying", []string{CredAccess}},
}

var idRe = regexp.MustCompile(`^T[0-9]{4}(\.[0-9]{3})?$`)

// ValidID reports whether s is shaped like an ATT&CK technique id
// (T1234 or T1234.001). It does not check that the id exists.
func ValidID(s string) bool { return idRe.MatchString(strings.TrimSpace(s)) }

// Lookup returns the catalog entry for id, and whether it is known.
func Lookup(id string) (Technique, bool) {
	t, ok := catalog[strings.TrimSpace(id)]
	return t, ok
}

// Name returns the technique name for id, or "" when the catalog does not
// know it.
func Name(id string) string { return catalog[strings.TrimSpace(id)].Name }

// Tactics returns the tactics a technique belongs to, or nil when unknown.
func Tactics(id string) []string { return catalog[strings.TrimSpace(id)].Tactics }

// Parent returns the parent technique id of a sub-technique ("T1027" for
// "T1027.002"), or the id itself.
func Parent(id string) string {
	id = strings.TrimSpace(id)
	if i := strings.IndexByte(id, '.'); i > 0 {
		return id[:i]
	}
	return id
}

// IDs returns every id in the catalog, sorted.
func IDs() []string {
	out := make([]string, 0, len(catalog))
	for id := range catalog {
		out = append(out, id)
	}
	sort.Strings(out)
	return out
}
