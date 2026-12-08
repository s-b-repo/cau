package persist

import (
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/s-b-repo/cau/scanner/linuxpkg"
)

const maxWinePrefixesPerUser = 32

var (
	wineDropzoneRe = regexp.MustCompile(`(?i)(?:^|[\s"'])(?:z:\\+(?:tmp|var\\+tmp|dev\\+shm|run\\+shm)\\+|/(?:tmp|var/tmp|dev/shm|run/shm)/|[a-z]:\\+users\\+[^\\]+\\+appdata\\+local\\+temp\\+|[a-z]:\\+windows\\+temp\\+)`)
	wineLOLBinRe   = regexp.MustCompile(`(?i)\b(?:powershell(?:\.exe)?|pwsh(?:\.exe)?|cmd(?:\.exe)?\s+/c|mshta(?:\.exe)?|wscript(?:\.exe)?|cscript(?:\.exe)?|rundll32(?:\.exe)?|regsvr32(?:\.exe)?|certutil(?:\.exe)?|bitsadmin(?:\.exe)?|msiexec(?:\.exe)?)\b`)
	wineBenignRun  = regexp.MustCompile(`(?i)\b(?:winemenubuilder|wineboot|services|plugplay|winedevice|explorer)\.exe\b`)
)

var wineStartupExts = map[string]bool{
	".exe": true, ".dll": true, ".bat": true, ".cmd": true, ".ps1": true,
	".vbs": true, ".vbe": true, ".js": true, ".jse": true, ".hta": true,
	".lnk": true, ".scr": true, ".msi": true, ".com": true, ".pif": true,
}

// checkWine audits Wine and Proton prefixes for Windows-style persistence
// (registry Run/RunOnce/Winlogon/IFEO keys in user.reg/system.reg and Windows
// Startup folder items). Windows malware running under Wine on Linux uses the
// same registry and Startup autoruns that Wine replays on prefix boot.
func (a *audit) checkWine(accounts []account) {
	for _, u := range accounts {
		prefixes := a.discoverWinePrefixes(u.home)
		for _, pref := range prefixes {
			a.auditWineRegistry(filepath.Join(pref, "user.reg"))
			a.auditWineRegistry(filepath.Join(pref, "system.reg"))
			a.auditWineStartup(pref)
		}
	}
}

func (a *audit) discoverWinePrefixes(home string) []string {
	var out []string
	defaultPref := filepath.Join(home, ".wine")
	if fi, err := os.Lstat(filepath.Join(a.root, defaultPref)); err == nil && fi.IsDir() {
		out = append(out, defaultPref)
	}
	prefixesRoot := filepath.Join(home, ".local/share/wineprefixes")
	entries, err := os.ReadDir(filepath.Join(a.root, prefixesRoot))
	if err != nil {
		return out
	}
	for _, e := range entries {
		if len(out) >= maxWinePrefixesPerUser {
			break
		}
		if e.IsDir() && e.Type()&os.ModeSymlink == 0 {
			out = append(out, filepath.Join(prefixesRoot, e.Name()))
		}
	}
	return out
}

func (a *audit) auditWineRegistry(rel string) {
	lines := a.read(rel)
	if len(lines) == 0 {
		return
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
				Path: rel, Line: lineNum, Detail: detail,
				Evidence: keyName + "=" + val,
			})

		case isWineIFEOSection(section) && strings.EqualFold(keyName, "debugger"):
			a.add(Finding{
				Class: "persist.wine.ifeo-debugger", Score: 8, Technique: techUdev,
				Path: rel, Line: lineNum,
				Detail:   "Wine Image File Execution Options Debugger hijacks program execution",
				Evidence: section + " -> " + val,
			})

		case isWineWinlogonSection(section) && (strings.EqualFold(keyName, "shell") || strings.EqualFold(keyName, "userinit")):
			lowerVal := strings.ToLower(strings.TrimSpace(val))
			if lowerVal == "explorer.exe" || lowerVal == "userinit.exe" || lowerVal == "userinit.exe," {
				continue
			}
			a.add(Finding{
				Class: "persist.wine.winlogon-hijack", Score: 8, Technique: techWinRun,
				Path: rel, Line: lineNum,
				Detail:   "Wine Winlogon Shell/Userinit registry value was altered for persistence",
				Evidence: keyName + "=" + val,
			})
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
