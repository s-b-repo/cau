package procscan

import (
	"path"
	"strings"
)

// Desktop (Windows and macOS) response policy. It is written as pure functions
// of names and paths so that every platform's rules are tested on every host.
//
// The policy is:
//   - A kill needs the process confirmed, and when the responder's own
//     ancestry cannot be traced to the root (always the case for a Windows
//     service, whose wininit and smss parents have exited), two independent
//     kinds of malicious evidence: the command line, a threat-intel match, a
//     masqueraded image and an image in a staging location each count once.
//   - The responder and every ancestor it can see are never killed, and a
//     "parent" created after its child is a reused PID, not an ancestor.
//   - Images that run the operating system are protected by location, with
//     an allowlist for the script hosts and proxy-execution binaries that
//     attackers live off, and for the user-writable folders inside the
//     Windows directory.

// Evidence kinds.
const (
	evidenceCmdline    = "cmdline"
	evidenceIntel      = "intel"
	evidenceMasquerade = "masquerade"
	evidenceLocation   = "location"
)

// classStagingImage scores below the flag threshold on purpose: running from
// a temporary folder corroborates, it never condemns.
const classStagingImage = "procscan.desktop.staging-image"

// evidenceKinds counts the independent kinds of malicious evidence on p.
// cmdlineFindings already zeroes all but the strongest command-line finding,
// and a zero-score finding is context, not evidence.
func evidenceKinds(p Process) int {
	kinds := map[string]bool{}
	for _, f := range p.Findings {
		if f.Score <= 0 {
			continue
		}
		switch {
		case strings.HasPrefix(f.Class, "procscan.cmdline."):
			kinds[evidenceCmdline] = true
		case strings.HasPrefix(f.Class, "procscan.intel."):
			kinds[evidenceIntel] = true
		case strings.HasPrefix(f.Class, "procscan.masquerade."):
			kinds[evidenceMasquerade] = true
		case f.Class == classStagingImage:
			kinds[evidenceLocation] = true
		default:
			kinds[f.Class] = true
		}
	}
	return len(kinds)
}

// desktopAncestors returns pid and every ancestor visible in parents, and
// whether the chain reached the root. A parent created after its child is a
// later process that reused the dead parent's PID: the walk stops there
// rather than protecting it, so malware cannot shelter in a reused number.
func desktopAncestors(parents map[int]int, created map[int]uint64, pid int) (map[int]bool, bool) {
	protected := make(map[int]bool)
	for pid > 4 {
		parent, found := parents[pid]
		if !found || protected[pid] {
			return protected, false
		}
		protected[pid] = true
		if c, p := created[pid], created[parent]; c != 0 && p != 0 && p > c {
			return protected, false
		}
		pid = parent
	}
	return protected, true
}

// ── Windows ────────────────────────────────────────────────────────────────

// windowsCoreNames are the processes that run Windows. Each is genuine only
// at its system location; the same name anywhere else is masquerading.
var windowsCoreNames = map[string]bool{
	"svchost.exe": true, "lsass.exe": true, "lsaiso.exe": true, "csrss.exe": true,
	"services.exe": true, "winlogon.exe": true, "wininit.exe": true, "smss.exe": true,
	"taskhostw.exe": true, "dllhost.exe": true, "conhost.exe": true, "spoolsv.exe": true,
	"runtimebroker.exe": true, "sihost.exe": true, "fontdrvhost.exe": true, "dwm.exe": true,
	"ctfmon.exe": true, "searchindexer.exe": true, "wuauclt.exe": true, "rundll32.exe": true,
	"explorer.exe": true, "userinit.exe": true, "logonui.exe": true, "audiodg.exe": true,
}

// windowsLookalikeTargets are the names most often imitated one keystroke
// away (scvhost.exe, lsasss.exe). Short names are left out: an edit away from
// dwm.exe is too many ordinary programs.
var windowsLookalikeTargets = []string{"svchost.exe", "lsass.exe", "csrss.exe", "winlogon.exe", "wininit.exe", "services.exe", "explorer.exe", "spoolsv.exe", "taskhostw.exe"}

// windowsKillableSystemImages are binaries inside the Windows directory that
// attackers use to run their code (LOLBAS script hosts and proxies). They are
// still killed only on two kinds of evidence when ancestry is incomplete.
var windowsKillableSystemImages = map[string]bool{
	"powershell.exe": true, "pwsh.exe": true, "powershell_ise.exe": true, "cmd.exe": true,
	"wscript.exe": true, "cscript.exe": true, "mshta.exe": true, "rundll32.exe": true,
	"regsvr32.exe": true, "certutil.exe": true, "bitsadmin.exe": true, "msbuild.exe": true,
	"installutil.exe": true, "regasm.exe": true, "regsvcs.exe": true, "cmstp.exe": true,
	"forfiles.exe": true, "curl.exe": true, "wmic.exe": true, "hh.exe": true,
	"odbcconf.exe": true, "pcalua.exe": true, "mavinject.exe": true, "presentationhost.exe": true,
	"ftp.exe": true, "tftp.exe": true, "msxsl.exe": true, "scriptrunner.exe": true,
	"syncappvpublishingserver.exe": true, "ieexec.exe": true, "msdt.exe": true, "control.exe": true,
}

// windowsWritableSubdirs are folders inside the Windows directory that
// ordinary users can write to, so nothing there is the operating system.
var windowsWritableSubdirs = []string{
	`temp\`, `tasks\`, `tracing\`, `registration\crmlog\`, `debug\`,
	`system32\tasks\`, `system32\fxstmp\`, `system32\com\dmp\`,
	`system32\microsoft\crypto\rsa\machinekeys\`, `system32\spool\printers\`,
	`system32\spool\servers\`, `system32\spool\drivers\color\`,
	`syswow64\tasks\`, `syswow64\fxstmp\`, `syswow64\com\dmp\`,
}

var windowsStagingMarkers = []string{`\appdata\local\temp\`, `\users\public\`, `\$recycle.bin\`, `\perflogs\`}

func windowsPath(p string) string { return strings.ToLower(strings.ReplaceAll(p, "/", `\`)) }

func windowsBase(p string) string {
	p = windowsPath(p)
	return p[strings.LastIndex(p, `\`)+1:]
}

// windowsRelative returns image relative to root, both normalised, and
// whether image is inside root.
func windowsRelative(root, image string) (string, bool) {
	r, i := strings.TrimSuffix(windowsPath(root), `\`)+`\`, windowsPath(image)
	if r == `\` || !strings.HasPrefix(i, r) {
		return "", false
	}
	return i[len(r):], true
}

// windowsProtectedImage reports whether an image inside the Windows directory
// (rel is its path relative to that directory) must never be killed.
func windowsProtectedImage(rel string) bool {
	rel = windowsPath(rel)
	for _, d := range windowsWritableSubdirs {
		if strings.HasPrefix(rel, d) {
			return false
		}
	}
	return !windowsKillableSystemImages[windowsBase(rel)]
}

func windowsGenuineCore(root, image string) bool {
	rel, inside := windowsRelative(root, image)
	if !inside {
		return false
	}
	name := windowsBase(rel)
	return rel == `system32\`+name || rel == `syswow64\`+name || (name == "explorer.exe" && rel == name)
}

// ── macOS ──────────────────────────────────────────────────────────────────

var macCoreNames = map[string]bool{
	"launchd": true, "kernel_task": true, "WindowServer": true, "loginwindow": true,
	"mds": true, "mds_stores": true, "mdworker": true, "syslogd": true, "configd": true,
	"coreaudiod": true, "cfprefsd": true, "trustd": true, "securityd": true, "sshd": true,
	"softwareupdated": true, "opendirectoryd": true, "notifyd": true, "distnoted": true,
	"UserEventAgent": true, "Finder": true, "Dock": true, "SystemUIServer": true,
}

// macSystemDirs hold the operating system: daemons, agents and frameworks.
// /bin and /usr/bin are not in the list: they hold the shells, interpreters
// and transfer tools a reverse shell is made of.
var macSystemDirs = []string{"/System/", "/usr/libexec/", "/usr/sbin/", "/sbin/", "/usr/lib/", "/Library/Apple/"}

var macStagingDirs = []string{"/tmp/", "/private/tmp/", "/var/tmp/", "/private/var/tmp/", "/Users/Shared/"}

// macNormalizePath collapses macOS APFS firmlink prefixes (/System/Volumes/Data)
// and cleans the path so user-writable locations under the Data volume are never
// confused with the sealed /System volume.
func macNormalizePath(p string) string {
	p = path.Clean(p)
	lower := strings.ToLower(p)
	const dataPrefix = "/system/volumes/data"
	if lower == dataPrefix {
		return "/"
	}
	if strings.HasPrefix(lower, dataPrefix+"/") {
		return p[len(dataPrefix):]
	}
	return p
}

// macProtectedImage reports whether an image belongs to the operating system.
// Comparison is case-insensitive because APFS is case-insensitive by default.
func macProtectedImage(p string) bool {
	lower := strings.ToLower(macNormalizePath(p)) + "/"
	for _, d := range macSystemDirs {
		if strings.HasPrefix(lower, strings.ToLower(d)) {
			return true
		}
	}
	return false
}

func macStaging(p string) bool {
	lower := strings.ToLower(macNormalizePath(p)) + "/"
	for _, d := range macStagingDirs {
		if strings.HasPrefix(lower, strings.ToLower(d)) {
			return true
		}
	}
	// Per-user temporary folders, except App Translocation, where macOS runs
	// every quarantined app from until it is moved.
	return strings.HasPrefix(lower, "/private/var/folders/") && !strings.Contains(lower, "/apptranslocation/")
}

// ── image findings ─────────────────────────────────────────────────────────

// desktopImageFindings judges where a process's image lives. source is the
// collector ("windows-cim-process" or "macos-ps"); systemRoot is the Windows
// directory.
func desktopImageFindings(source, image, systemRoot string) []Finding {
	if image == "" {
		return nil
	}
	var out []Finding
	switch source {
	case "windows-cim-process":
		name, lower := windowsBase(image), windowsPath(image)
		if windowsCoreNames[name] && !windowsGenuineCore(systemRoot, image) {
			out = append(out, Finding{Class: "procscan.masquerade.name-location", Score: 9, Technique: "T1036.005",
				Detail: "a Windows system process name running from outside its system folder", Evidence: image})
		} else if !windowsCoreNames[name] {
			for _, target := range windowsLookalikeTargets {
				if editDistanceOne(name, target) {
					out = append(out, Finding{Class: "procscan.masquerade.lookalike-name", Score: 9, Technique: "T1036.005",
						Detail: "a process name one keystroke from " + target, Evidence: image})
					break
				}
			}
		}
		staging := false
		for _, m := range windowsStagingMarkers {
			staging = staging || strings.Contains(lower, m)
		}
		if rel, inside := windowsRelative(systemRoot, image); inside {
			for _, d := range windowsWritableSubdirs {
				staging = staging || strings.HasPrefix(rel, d)
			}
		}
		if staging {
			out = append(out, Finding{Class: classStagingImage, Score: 3, Technique: "T1036.005",
				Detail: "the program runs from a temporary or shared writable folder", Evidence: image})
		}
	case "macos-ps":
		name := path.Base(image)
		if macCoreNames[name] && !macProtectedImage(image) {
			out = append(out, Finding{Class: "procscan.masquerade.name-location", Score: 9, Technique: "T1036.005",
				Detail: "a macOS system process name running from outside the system folders", Evidence: image})
		}
		if macStaging(image) {
			out = append(out, Finding{Class: classStagingImage, Score: 3, Technique: "T1036.005",
				Detail: "the program runs from a temporary or shared writable folder", Evidence: image})
		}
	}
	return out
}

// editDistanceOne reports whether a and b differ by exactly one insertion,
// deletion, substitution or adjacent transposition.
func editDistanceOne(a, b string) bool {
	if a == b {
		return false
	}
	la, lb := len(a), len(b)
	if la-lb > 1 || lb-la > 1 {
		return false
	}
	i := 0
	for i < la && i < lb && a[i] == b[i] {
		i++
	}
	switch {
	case la == lb:
		if a[i+1:] == b[i+1:] {
			return true // substitution
		}
		return i+1 < la && a[i] == b[i+1] && a[i+1] == b[i] && a[i+2:] == b[i+2:] // transposition
	case la > lb:
		return a[i+1:] == b[i:]
	default:
		return a[i:] == b[i+1:]
	}
}
