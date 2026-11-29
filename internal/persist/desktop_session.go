package persist

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// Desktop-session launch points: what a KDE Plasma login, logout, terminal,
// file-manager action or D-Bus request runs. Most have no ATT&CK sub-technique
// of their own (PLAN.md's session-plane rows), so they carry the parent
// technique and say what they are in the class.
const (
	techLogonScript = "T1037" // Boot or Logon Initialization Scripts
	techDesktopEvt  = "T1546" // Event Triggered Execution
	techCredStore   = "T1555" // Credentials from Password Stores
	techDestroy     = "T1485" // Data Destruction
)

// Session scripts Plasma runs for every login. Files under env/ are sourced
// into the session before anything starts, so whatever they export reaches
// every program the user runs. shutdown/ runs at logout; autostart-scripts/
// is the Plasma 5 form that Plasma 6 migrates to XDG autostart.
var plasmaSystemScriptDirs = []string{"etc/xdg/plasma-workspace/env", "etc/xdg/plasma-workspace/shutdown"}
var plasmaUserScriptDirs = []string{".config/plasma-workspace/env", ".config/plasma-workspace/shutdown", ".config/autostart-scripts"}

// Dolphin and every KIO file dialog offer service-menu actions. Exec runs on
// one click, from a menu entry whose name is chosen by whoever wrote the file.
var serviceMenuSystemDirs = []string{"usr/local/share/kio/servicemenus", "usr/local/share/kservices5/ServiceMenus"}
var serviceMenuUserDirs = []string{".local/share/kio/servicemenus", ".local/share/kservices5/ServiceMenus"}

// Session-bus activation: the bus starts Exec the first time any client asks
// for Name. The user's own directory is searched before the system's, so a file
// there wins a name the real service has not claimed yet.
var dbusSystemDirs = []string{"usr/local/share/dbus-1/services"}
var dbusUserDirs = []string{".local/share/dbus-1/services"}

// Plasma packages that execute script: widgets (QML can run shell commands
// through the executable data engine), KWin scripts (JavaScript inside the
// compositor, with D-Bus access) and global themes (layout scripts run on
// apply). Only the user's own copies are read; system ones are package-owned.
var plasmaPackageUserDirs = []string{".local/share/plasma/plasmoids", ".local/share/plasma/look-and-feel", ".local/share/kwin/scripts"}

// dbusSensitiveNames are bus names that broker secrets, consent or the screen
// lock. A user-level activation file claiming one starts the attacker's program
// in the real service's place: the wallet and keyring receive passwords, the
// portals grant screen capture and file access, and the screen saver decides
// whether the session unlocks.
var dbusSensitiveNames = []string{
	"org.freedesktop.secrets",
	"org.freedesktop.impl.portal.",
	"org.freedesktop.portal.",
	"org.freedesktop.ScreenSaver",
	"org.freedesktop.PolicyKit1",
	"org.kde.kwalletd",
	"org.kde.screensaver",
	"org.kde.polkit",
	"org.gnome.keyring",
	"org.gnome.ScreenSaver",
}

var (
	desktopExec      = regexp.MustCompile(`^\s*(?:Try)?Exec\s*=`)
	konsoleCommand   = regexp.MustCompile(`^\s*Command\s*=`)
	dbusName         = regexp.MustCompile(`^\s*Name\s*=\s*(\S+)\s*$`)
	executableEngine = regexp.MustCompile(`engine\s*:\s*["']executable["']`)
	// A recursive, forced delete of a home directory or the root. The 2024
	// global-theme incident wiped home directories this way from a script the
	// theme ran on apply.
	destructiveRemove = regexp.MustCompile(`\brm\s+(?:-[a-zA-Z]*(?:[rR][a-zA-Z]*f|f[a-zA-Z]*[rR])[a-zA-Z]*|-[a-zA-Z]*[rR][a-zA-Z]*\s+-[a-zA-Z]*f[a-zA-Z]*|-[a-zA-Z]*f[a-zA-Z]*\s+-[a-zA-Z]*[rR][a-zA-Z]*)\s+(?:--\s+)?["']?(?:(?:~|\$HOME|\$\{HOME\})/?|/)\*?["']?(?:[\s;&|)]|$)`)
)

func (a *audit) checkDesktopSession(accounts []account) {
	a.checkPlasmaScripts(accounts)
	a.checkKonsoleProfiles(accounts)
	a.checkServiceMenus(accounts)
	a.checkDBusActivation(accounts)
	a.checkPlasmaPackages(accounts)
}

func userDirs(accounts []account, rels []string) []string {
	var out []string
	for _, u := range accounts {
		for _, r := range rels {
			out = append(out, filepath.Join(u.home, r))
		}
	}
	return out
}

func (a *audit) checkPlasmaScripts(accounts []account) {
	dirs := append(append([]string{}, plasmaSystemScriptDirs...), userDirs(accounts, plasmaUserScriptDirs)...)
	for _, d := range dirs {
		for _, rel := range a.list(d) {
			lines := a.read(rel)
			if lines == nil {
				continue
			}
			a.add(Finding{Class: "persist.plasma-session.script", Score: 3, Technique: techLogonScript, Path: rel,
				Detail: "a script runs in every Plasma session; check it is one you installed"})
			a.scanExec(rel, lines, "persist.plasma-session", techLogonScript, nil)
			for i, line := range lines {
				if preloadExport.MatchString(line) {
					a.add(Finding{Class: "persist.plasma-session.preload", Score: 9, Technique: techPreload, Path: rel, Line: i + 1,
						Detail: "a Plasma session script forces a library into every program of the desktop session", Evidence: line})
				}
			}
		}
	}
}

// checkKonsoleProfiles reads the command each Konsole profile starts. A profile
// that runs something before (or instead of) the shell does so in every new
// terminal tab, which is shell-configuration persistence outside the rc files.
func (a *audit) checkKonsoleProfiles(accounts []account) {
	for _, d := range userDirs(accounts, []string{".local/share/konsole"}) {
		for _, rel := range a.list(d) {
			if !strings.HasSuffix(rel, ".profile") {
				continue
			}
			a.scanExec(rel, a.read(rel), "persist.konsole-profile", techShellCfg, konsoleCommand.MatchString)
		}
	}
}

func (a *audit) checkServiceMenus(accounts []account) {
	dirs := append(append([]string{}, serviceMenuSystemDirs...), userDirs(accounts, serviceMenuUserDirs)...)
	for _, d := range dirs {
		for _, rel := range a.list(d) {
			if strings.HasSuffix(rel, ".desktop") {
				a.scanExec(rel, a.read(rel), "persist.service-menu", techDesktopEvt, desktopExec.MatchString)
			}
		}
	}
}

func (a *audit) checkDBusActivation(accounts []account) {
	dirs := append(append([]string{}, dbusSystemDirs...), userDirs(accounts, dbusUserDirs)...)
	for _, d := range dirs {
		for _, rel := range a.list(d) {
			if !strings.HasSuffix(rel, ".service") {
				continue
			}
			lines := a.read(rel)
			a.scanExec(rel, lines, "persist.dbus-activation", techDesktopEvt, desktopExec.MatchString)
			for i, line := range lines {
				m := dbusName.FindStringSubmatch(line)
				if m == nil || !sensitiveBusName(m[1]) {
					continue
				}
				a.add(Finding{Class: "persist.dbus-activation.sensitive-name", Score: 9, Technique: techCredStore, Path: rel, Line: i + 1,
					Detail: "a non-system activation file claims a bus name that brokers secrets, consent or the screen lock", Evidence: line})
			}
		}
	}
}

func sensitiveBusName(name string) bool {
	for _, s := range dbusSensitiveNames {
		if !strings.HasPrefix(name, s) {
			continue
		}
		// A family ends in a dot; a single name matches itself and its
		// versioned or suffixed forms (kwalletd6, polkit-kde-authentication-agent-1).
		if len(name) == len(s) || strings.HasSuffix(s, ".") {
			return true
		}
		if c := name[len(s)]; c == '.' || c == '-' || c >= '0' && c <= '9' {
			return true
		}
	}
	return false
}

// checkPlasmaPackages reads the script inside the user's own Plasma widgets,
// global themes and KWin scripts. A home directory belongs to its user, so the
// walk refuses a symlink anywhere between the home and the file: a root audit
// must not be pointed at another tree by a link a user planted.
func (a *audit) checkPlasmaPackages(accounts []account) {
	walked := 0
	for _, u := range accounts {
		for _, d := range plasmaPackageUserDirs {
			rel := filepath.Join(u.home, d)
			if !a.unlinkedBelow(u.home, rel) {
				continue
			}
			base := filepath.Join(a.root, rel)
			capped := false
			err := filepath.WalkDir(base, func(p string, e fs.DirEntry, err error) error { // audit:ok the base and every parent below the home were checked to be real directories
				if err != nil {
					if p != base || !errors.Is(err, fs.ErrNotExist) {
						if r, relErr := filepath.Rel(a.root, p); relErr == nil {
							a.noteUnreadable(r)
						}
					}
					return nil
				}
				if walked++; walked > a.maxWalk {
					capped = true
					return filepath.SkipAll
				}
				if e.Type()&fs.ModeSymlink != 0 {
					if r, relErr := filepath.Rel(a.root, p); relErr == nil {
						a.noteSymlink(r)
					}
					return nil
				}
				if !e.Type().IsRegular() {
					return nil
				}
				ext := strings.ToLower(filepath.Ext(p))
				if ext != ".qml" && ext != ".js" && ext != ".sh" && ext != ".py" {
					return nil
				}
				r, relErr := filepath.Rel(a.root, p)
				if relErr != nil {
					return nil
				}
				a.scanPlasmaScript(r)
				return nil
			})
			if err != nil || capped {
				a.noteUnreadable(rel)
			}
		}
	}
}

func (a *audit) scanPlasmaScript(rel string) {
	lines := a.read(rel)
	if lines == nil {
		return
	}
	a.scanScript(rel, lines, "persist.plasma-package", techDesktopEvt)
	runsCommands := strings.HasSuffix(rel, ".sh") || strings.HasSuffix(rel, ".py")
	for _, line := range lines {
		if executableEngine.MatchString(line) {
			runsCommands = true
			break
		}
	}
	if !runsCommands {
		return
	}
	if strings.HasSuffix(rel, ".qml") {
		a.add(Finding{Class: "persist.plasma-package.executable-engine", Score: 4, Technique: techDesktopEvt, Path: rel,
			Detail: "a Plasma widget can run shell commands; check it came from a source you trust"})
	}
	for i, line := range lines {
		if comment(line) || strings.HasPrefix(strings.TrimSpace(line), "//") {
			continue
		}
		if destructiveRemove.MatchString(line) {
			a.add(Finding{Class: "persist.plasma-package.destructive-remove", Score: 9, Technique: techDestroy, Path: rel, Line: i + 1,
				Detail: "a Plasma package that runs commands deletes a home directory or the root recursively", Evidence: line})
		}
	}
}

// unlinkedBelow reports whether every component from home down to rel is a
// real directory. A missing component means there is nothing to read; a
// symlink is judged by noteSymlink and not followed.
func (a *audit) unlinkedBelow(home, rel string) bool {
	tail, err := filepath.Rel(home, rel)
	if err != nil || strings.HasPrefix(tail, "..") {
		return false
	}
	cur := home
	for _, part := range strings.Split(tail, string(filepath.Separator)) {
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(filepath.Join(a.root, cur))
		if err != nil {
			if !errors.Is(err, fs.ErrNotExist) {
				a.noteUnreadable(cur)
			}
			return false
		}
		if fi.Mode()&fs.ModeSymlink != 0 {
			a.noteSymlink(cur)
			return false
		}
		if !fi.IsDir() {
			return false
		}
	}
	return true
}
