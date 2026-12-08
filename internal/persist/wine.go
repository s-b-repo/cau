package persist

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/s-b-repo/cau/internal/targets"
	"github.com/s-b-repo/cau/scanner/linuxpkg"
)

const (
	techWinService = "T1543.003" // Create or Modify System Process: Windows Service
	techAppInit    = "T1546.010" // Event Triggered Execution: AppInit DLLs
	techDLLHijack  = "T1574"     // Hijack Execution Flow
)

var (
	wineDropzoneRe   = regexp.MustCompile(`(?i)(?:^|[\s"'])(?:z:\\+(?:tmp|var\\+tmp|dev\\+shm|run\\+shm)\\+|/(?:tmp|var/tmp|dev/shm|run/shm)/|[a-z]:\\+users\\+[^\\]+\\+appdata\\+local\\+temp\\+|[a-z]:\\+windows\\+temp\\+)`)
	wineLOLBinRe     = regexp.MustCompile(`(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?\s+/c|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|msiexec(?:\.exe)?)\b`)
	wineBenignRun    = regexp.MustCompile(`(?i)\b(?:winemenubuilder|wineboot|services|plugplay|winedevice|explorer)\.exe\b`)
	wineBenignSvcImg = regexp.MustCompile(`(?i)^(?:c:\\+windows\\+system32\\+|system32\\+|\\+systemroot\\+system32\\+)(?:svchost|services|spoolsv|rpcss|plugplay|winedevice|winebus|winehid|mountmgr|nsiproxy|ndis|http|winmgmt|taskhost|lsass|wininit|csrss)\.exe\b`)
)

var wineStartupExts = map[string]bool{
	".exe": true, ".dll": true, ".bat": true, ".cmd": true, ".ps1": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true, ".hta": true,
	".lnk": true, ".scr": true, ".msi": true, ".com": true, ".pif": true,
}

// checkWine audits Wine, Proton, Bottles, Lutris, Heroic, PlayOnLinux, and
// CrossOver prefixes for Windows-style persistence (registry Run/RunOnce/
// Winlogon/IFEO/Services/AppInit_DLLs/DllOverrides in user.reg/system.reg and
// Windows Startup folder items). Windows malware running under Wine on Linux
// uses the same registry and Startup autoruns that Wine replays on prefix boot.
func (a *audit) checkWine(accounts []account) {
	homes := make([]string, 0, len(accounts))
	for _, u := range accounts {
		homes = append(homes, u.home)
	}
	prefixes := targets.DiscoverWinePrefixes(targets.Options{
		HostRoot: a.root,
		HomeDirs: homes,
	})
	for _, pfx := range prefixes {
		pref := pfx.RelPath
		a.auditWineRegistry(pref, filepath.Join(pref, "user.reg"))
		a.auditWineRegistry(pref, filepath.Join(pref, "system.reg"))
		a.auditWineStartup(pref)
	}
}

func (a *audit) auditWineRegistry(pref, rel string) {
	lines := a.read(rel)
	if len(lines) == 0 {
		return
	}
	absPrefix := filepath.Join(a.root, pref)
	resolveExec := func(val string) string {
		tok := firstCommandToken(val)
		if tok == "" {
			return ""
		}
		resolved := targets.ResolveWinePath(tok, absPrefix)
		if resolved == "" {
			return ""
		}
		// Convert fixture paths rooted under a.root back to virtual host paths
		// so correlate.Linkable and defend file scanning agree.
		if a.root != "/" && a.root != "" {
			cleanRoot := filepath.Clean(a.root)
			if strings.HasPrefix(resolved, cleanRoot+string(filepath.Separator)) {
				return "/" + strings.TrimPrefix(filepath.ToSlash(strings.TrimPrefix(resolved, cleanRoot)), "/")
			}
		}
		return resolved
	}

	section := ""
	for i, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, ";") || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasPrefix(line, "[") {
			if end := strings.IndexByte(line, ']'); end > 1 {
				section = normalizeWineRegKey(line[1:end])
			} else {
				section = ""
			}
			continue
		}
		if section == "" {
			continue
		}
		keyName, val, ok := parseWineRegValue(line)
		if !ok || val == "" {
			continue
		}
		lineNum := i + 1

		switch {
		case isWineRunSection(section):
			if wineBenignRun.MatchString(val) {
				continue
			}
			score := 6
			detail := "Wine registry autorun entry launches a Windows program on prefix start"
			if isHostileWineValue(val) {
				score = 9
				detail = "Wine registry autorun entry launches a Windows LOLBin or dropzone payload"
			}
			a.add(Finding{
				Class: "persist.wine.registry-autorun", Score: score, Technique: techWinRun,
				Path: rel, Line: lineNum, Executable: resolveExec(val),
				Detail:   detail,
				Evidence: keyName + "=" + val,
			})

		case isWineIFEOSection(section) && strings.EqualFold(keyName, "debugger"):
			a.add(Finding{
				Class: "persist.wine.ifeo-debugger", Score: 8, Technique: techUdev,
				Path: rel, Line: lineNum, Executable: resolveExec(val),
				Detail:   "Wine Image File Execution Options Debugger hijacks program execution",
				Evidence: section + " -> " + val,
			})

		case isWineWinlogonSection(section) && (strings.EqualFold(keyName, "shell") || strings.EqualFold(keyName, "userinit")):
			lowerVal := strings.ToLower(strings.TrimSpace(val))
			if lowerVal == "explorer.exe" || lowerVal == "userinit.exe" || lowerVal == "userinit.exe," {
				continue
			}
			execPath := ""
			for _, part := range strings.Split(val, ",") {
				p := strings.TrimSpace(part)
				if p == "" || strings.EqualFold(p, "explorer.exe") || strings.EqualFold(p, "userinit.exe") {
					continue
				}
				if resolved := resolveExec(p); resolved != "" {
					execPath = resolved
					break
				}
			}
			a.add(Finding{
				Class: "persist.wine.winlogon-hijack", Score: 8, Technique: techWinRun,
				Path: rel, Line: lineNum, Executable: execPath,
				Detail:   "Wine Winlogon Shell/Userinit registry value was altered for persistence",
				Evidence: keyName + "=" + val,
			})

		case isWineServiceSection(section) && strings.EqualFold(keyName, "imagepath"):
			if wineBenignSvcImg.MatchString(val) || !isHostileWineValue(val) {
				continue
			}
			a.add(Finding{
				Class: "persist.wine.service-autorun", Score: 9, Technique: techWinService,
				Path: rel, Line: lineNum, Executable: resolveExec(val),
				Detail:   "Wine Windows service ImagePath launches a LOLBin or dropzone payload",
				Evidence: section + " -> " + val,
			})

		case isWineWindowsSection(section) && strings.EqualFold(keyName, "appinit_dlls"):
			trimmed := strings.TrimSpace(val)
			if trimmed == "" {
				continue
			}
			a.add(Finding{
				Class: "persist.wine.appinit-dlls", Score: 8, Technique: techAppInit,
				Path: rel, Line: lineNum, Executable: resolveExec(trimmed),
				Detail:   "Wine AppInit_DLLs injects a DLL into every Windows GUI process in the prefix",
				Evidence: keyName + "=" + trimmed,
			})

		case isWineDllOverridesSection(section):
			// Legitimate prefixes override DLLs by mode ("native,builtin") using
			// bare names (e.g. "d3d11"="native,builtin"). Flag explicit dropzone
			// or hidden DLL paths configured in DllOverrides.
			if isDropzoneWineOverride(keyName) || isDropzoneWineOverride(val) {
				execPath := resolveExec(keyName)
				if execPath == "" {
					execPath = resolveExec(val)
				}
				a.add(Finding{
					Class: "persist.wine.dll-override", Score: 8, Technique: techDLLHijack,
					Path: rel, Line: lineNum, Executable: execPath,
					Detail:   "Wine DllOverrides redirects a library to a world-writable or hidden path",
					Evidence: keyName + "=" + val,
				})
			}
		}
	}
}

func (a *audit) auditWineStartup(pref string) {
	dirs := []string{
		filepath.Join(pref, "drive_c/ProgramData/Microsoft/Windows/Start Menu/Programs/Startup"),
	}
	usersRel := filepath.Join(pref, "drive_c/users")
	if entries, err := os.ReadDir(filepath.Join(a.root, usersRel)); err == nil {
		for _, e := range entries {
			if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
				dirs = append(dirs,
					filepath.Join(usersRel, e.Name(), "AppData/Roaming/Microsoft/Windows/Start Menu/Programs/Startup"),
					filepath.Join(usersRel, e.Name(), "Start Menu/Programs/Startup"),
				)
			}
		}
	}
	for _, dir := range dirs {
		for _, rel := range a.list(dir) {
			ext := strings.ToLower(filepath.Ext(rel))
			if !wineStartupExts[ext] {
				continue
			}
			a.add(Finding{
				Class: "persist.wine.startup-item", Score: 8, Technique: techWinRun,
				Path: rel, Executable: "/" + strings.TrimPrefix(rel, "/"),
				Detail:   "executable or script placed in a Wine Windows Startup folder",
				Evidence: filepath.Base(rel),
			})
		}
	}
}

func normalizeWineRegKey(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	for strings.Contains(s, `\\`) {
		s = strings.ReplaceAll(s, `\\`, `\`)
	}
	return s
}

func isWineRunSection(sec string) bool {
	switch sec {
	case `software\microsoft\windows\currentversion\run`,
		`software\microsoft\windows\currentversion\runonce`,
		`software\microsoft\windows\currentversion\runservices`,
		`software\microsoft\windows\currentversion\runservicesonce`,
		`software\wow6432node\microsoft\windows\currentversion\run`,
		`software\wow6432node\microsoft\windows\currentversion\runonce`:
		return true
	}
	return false
}

func isWineIFEOSection(sec string) bool {
	return strings.HasPrefix(sec, `software\microsoft\windows nt\currentversion\image file execution options\`) ||
		strings.HasPrefix(sec, `software\wow6432node\microsoft\windows nt\currentversion\image file execution options\`)
}

func isWineWinlogonSection(sec string) bool {
	return sec == `software\microsoft\windows nt\currentversion\winlogon`
}

func isWineServiceSection(sec string) bool {
	const prefix = `system\currentcontrolset\services\`
	if !strings.HasPrefix(sec, prefix) {
		return false
	}
	rest := sec[len(prefix):]
	return rest != "" && !strings.Contains(rest, `\`)
}

func isWineWindowsSection(sec string) bool {
	return sec == `software\microsoft\windows nt\currentversion\windows` ||
		sec == `software\wow6432node\microsoft\windows nt\currentversion\windows`
}

func isWineDllOverridesSection(sec string) bool {
	return sec == `software\wine\dlloverrides` || strings.HasPrefix(sec, `software\wine\appdefaults\`) && strings.HasSuffix(sec, `\dlloverrides`)
}

func isDropzoneWineOverride(s string) bool {
	if s == "" {
		return false
	}
	if wineDropzoneRe.MatchString(" " + s) {
		return true
	}
	norm := strings.ToLower(strings.ReplaceAll(s, `\`, `/`))
	for _, bad := range []string{"/tmp/", "/var/tmp/", "/dev/shm/", "/run/shm/", "z:/tmp/", "z:/var/tmp/", "z:/dev/shm/"} {
		if strings.Contains(norm, bad) {
			return true
		}
	}
	return false
}

func firstCommandToken(val string) string {
	s := strings.TrimSpace(val)
	if s == "" {
		return ""
	}
	if strings.HasPrefix(s, `"`) {
		if end := strings.IndexByte(s[1:], '"'); end > 0 {
			return s[1 : 1+end]
		}
	}
	if fields := strings.Fields(s); len(fields) > 0 {
		return strings.Trim(fields[0], `"'`)
	}
	return ""
}

func parseWineRegValue(line string) (name, val string, ok bool) {
	eq := strings.IndexByte(line, '=')
	if eq <= 0 {
		return "", "", false
	}
	rawName := strings.TrimSpace(line[:eq])
	rawVal := strings.TrimSpace(line[eq+1:])
	if !strings.HasPrefix(rawName, `"`) || !strings.HasSuffix(rawName, `"`) || len(rawName) < 2 {
		return "", "", false
	}
	name = rawName[1 : len(rawName)-1]
	if strings.HasPrefix(rawVal, `"`) && strings.HasSuffix(rawVal, `"`) && len(rawVal) >= 2 {
		val = strings.ReplaceAll(rawVal[1:len(rawVal)-1], `\\`, `\`)
		val = strings.ReplaceAll(val, `\"`, `"`)
		return name, strings.TrimSpace(val), true
	}
	return name, rawVal, true
}

func isHostileWineValue(val string) bool {
	if wineDropzoneRe.MatchString(val) || wineLOLBinRe.MatchString(val) {
		return true
	}
	for _, f := range linuxpkg.ScanText("persist", val) {
		if execVectors[f.Class] {
			return true
		}
	}
	return false
}
