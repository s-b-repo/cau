// Package trust holds the agent's configuration and the rules that decide
// whether a file on disk is worth believing.
//
// The agent is meant to be installed once and left running, which means its
// behaviour is decided by files, not by someone at a terminal. That makes those
// files a target: an attacker who can rewrite one line of configuration can
// redirect the incident stream to themselves, or point the agent at an empty
// threat feed, and nothing about the running daemon would look wrong. So a file
// this package loads has to earn it twice:
//
//   - Before it is read, by how it sits on disk. A configuration or feed file
//     that is a symlink, or writable by a group or by everyone, or owned by
//     somebody who is not the owner of the agent, is refused outright. Those
//     are not style preferences; each one is a way to change the file's
//     contents later without ever touching the file the agent checked.
//   - After it is read, by matching the signed baseline. That part lives in
//     internal/selftest, which records a digest per resource and an Ed25519
//     signature over the lot, plus pins for the settings that are not files.
//
// What this package deliberately does not do is let a failed check disable the
// agent. Refusing to run because a rules file changed would hand an attacker a
// one-file kill switch for the defence, which is a worse outcome than running
// on content that is one revision stale. Every caller here keeps the last known
// good value and raises the tamper as an incident instead.
package trust

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
)

// DefaultConfigPath is where the Linux packages install the agent's configuration.
const DefaultConfigPath = "/etc/cau/cau.conf"

// DefaultConfigPathForOS returns the platform-native configuration path.
func DefaultConfigPathForOS() string {
	switch runtime.GOOS {
	case "windows":
		if pf := os.Getenv("ProgramFiles"); pf != "" {
			return filepath.Join(pf, "CAU", "cau.conf")
		}
		return `C:\Program Files\CAU\cau.conf`
	case "darwin":
		return "/Library/Application Support/CAU/cau.conf"
	case "android":
		return "/data/local/tmp/cau/cau.conf"
	default:
		return DefaultConfigPath
	}
}

// DefaultSIEMPort is the Wazuh Manager API port, so an operator can write an
// address with no port and mean the obvious thing.
const DefaultSIEMPort = "55000"

// Errors a caller can branch on.
var (
	// ErrUnsafePath means the file cannot be trusted as it sits on disk,
	// regardless of its contents.
	ErrUnsafePath = errors.New("trust: file is not safe to read")
)

// Config is the agent's configuration. A zero value is valid and means "no
// configuration file", which is how the agent runs on a host where nobody has
// written one.
type Config struct {
	// Path is where this came from, or "" for defaults only.
	Path string

	// SIEM is the address incidents are forwarded to: an IP, a host, either
	// with a port, or a full URL. Empty means forwarding is off.
	SIEM            string
	SIEMUser        string
	SIEMPasswordEnv string
	SIEMCA          string
	SIEMInsecure    bool
	// SIEMCertPins are SHA-256 public-key pins for the manager. Several may be
	// listed, comma-separated, so a key can be rotated without an outage.
	SIEMCertPins []string

	// Response policy. Respond is "", "stop", "kill" or "none".
	Respond    string
	Quarantine *bool
	BlockExe   *bool
	Netblock   *bool
	ReportOnly *bool

	// QuarantineStore is where confirmed files are moved. It is settable here
	// because the daemon is a system service and the vault is not: the default
	// is under $HOME, which for a root-run cau-defend.service is /root, and the
	// unit's ProtectSystem=strict with ReadWritePaths makes everything outside
	// that list read-only — so on a packaged host every quarantine attempt
	// failed and the vault stayed empty. An operator can fix that here, in the
	// one file whose contents can be signed into the integrity baseline, rather
	// than by editing a unit file. See packaging/cau.conf.
	QuarantineStore string

	// Feed is the threat-intel feed path, when it is not the default.
	Feed string

	// ExcludePaths are trees the file layer does not scan and does not respond
	// in. There is no way to ask for this on the command line, and no default:
	// a scanner that ships with somewhere exempt would be a scanner that ships
	// blind in a way its operator never chose.
	//
	// It is a cau.conf key because this file is root-owned, must not be group-
	// or world-writable to be read at all, and its contents are signed into the
	// integrity baseline: an exclusion an attacker adds is drift, and drift
	// raises a CONFIRMED incident of its own. A --watch-root that could point
	// anywhere would be the cheaper way to make the agent blind.
	ExcludePaths []string

	// Unknown keys, kept so the caller can warn rather than silently ignore a
	// typo in a file nobody is watching.
	Unknown []string

	// ExcludeWarnings names the exclusion entries that were dropped rather
	// than applied. A stale entry excludes nothing today, and the tree it
	// names is scanned — which is the fail direction this file is written
	// for — so the caller reports the drop instead of the agent running on a
	// list that no longer says what the operator wrote.
	ExcludeWarnings []string
}

// LoadConfig reads a configuration file. A missing file is not an error: it
// returns a zero Config, because running without one is normal. A file that
// exists but cannot be trusted is an error, because quietly falling back to
// defaults is exactly what an attacker who made it unreadable would want.
func LoadConfig(path string) (Config, error) {
	if path == "" {
		path = DefaultConfigPathForOS()
	}
	// Open first, then verify the descriptor: a stat-then-open checks one
	// file and reads another if the path is swapped for a symlink to a
	// passing target in between. OpenNoFollow (O_NOFOLLOW|O_NONBLOCK, then
	// fstat) refuses a final-component symlink and cannot block on a FIFO;
	// type, mode and owner are then verified on the opened file itself.
	// The directory check stays path-based and best-effort, as in CheckFile.
	f, info, err := safefs.OpenNoFollow(path)
	if errors.Is(err, os.ErrNotExist) {
		return Config{}, nil
	}
	if errors.Is(err, safefs.ErrNotRegular) {
		return Config{}, fmt.Errorf("%w: %s: %v", ErrUnsafePath, path, err)
	}
	if err != nil {
		return Config{}, fmt.Errorf("trust: open %s: %w", path, err)
	}
	defer f.Close()
	if err := checkFileInfo(path, info); err != nil {
		return Config{}, err
	}
	cfg, err := parseConfig(f)
	if err != nil {
		return Config{}, fmt.Errorf("trust: %s: %w", path, err)
	}
	cfg.Path = path
	effective, warnings, err := ResolveExclusions(cfg.ExcludePaths)
	if err != nil {
		return Config{}, fmt.Errorf("trust: %s: %w", path, err)
	}
	cfg.ExcludePaths, cfg.ExcludeWarnings = effective, warnings
	return cfg, nil
}

// ResolveExclusions turns the raw exclusion list into the trees the file
// layer skips, the warnings about the entries it dropped, and the error that
// refuses the whole list.
//
// An entry that fails a hard rule — not absolute, the filesystem root, a system
// tree the persistence audit reads, or a path that exists and is not a
// directory — refuses the whole list: that is a config written to blind the
// agent, and the cheapest attack on an EDR is editing the one file that decides
// what it looks at.
//
// An entry that does not exist at all is a different thing: a stale line, from
// a tmpfs tree that came and went or a directory not created yet. Refusing it
// costs every other entry on the list — one stale path once took an operator's
// whole tooling tree out of the exclusion and filled the vault with the repo's
// own detection fixtures — so it is dropped and named instead. The fail
// direction is unchanged: the tree it names is scanned, not exempted.
//
// Because the file is root-owned and signed into the integrity baseline, the
// entry an attacker adds to carve out a directory they control is a directory
// that EXISTS, and it is applied and reported as drift, exactly as before.
func ResolveExclusions(paths []string) (effective, warnings []string, err error) {
	// because the cheapest attack on an EDR is not a new technique, it is editing
	// the one file that decides what it looks at.
	//
	// Every entry must be an absolute path that exists and resolves to a directory:
	// a relative path is a mistake and would silently exclude whatever the daemon's
	// working directory happened to be, and a path that does not exist yet is how a
	// world-writable directory gets carved out before anything lands in it.
	//
	// Two things cannot be excluded at all: the filesystem root, and the trees the
	// persistence and package layers read for what will run at boot. Excluding
	// either turns the agent into one that reports a host it is not watching.
	sep := string(filepath.Separator)
	checkProtected := func(orig, candidate string) error {
		return checkProtectedExclusion(orig, candidate, runtime.GOOS, sep)
	}
	for _, p := range paths {
		if !filepath.IsAbs(p) {
			return nil, nil, fmt.Errorf("exclude %q is not an absolute path: an exclusion nobody can name from the agent's working directory is a mistake", p)
		}
		resolved := filepath.Clean(p)
		if err := checkProtected(p, resolved); err != nil {
			return nil, nil, err
		}
		info, statErr := os.Stat(p)
		if statErr != nil {
			if errors.Is(statErr, fs.ErrNotExist) {
				// Stale, not hostile: the tree excludes nothing today, and
				// the direction of the failure is that it is scanned.
				warnings = append(warnings, fmt.Sprintf("exclude %q does not exist, so it excludes nothing and that tree is scanned", p))
				continue
			}
			return nil, nil, fmt.Errorf("exclude %q cannot be read: %w", p, statErr)
		}
		if !info.IsDir() {
			return nil, nil, fmt.Errorf("exclude %q is not a directory: only a tree can be exempted", p)
		}
		if realPath, err := filepath.EvalSymlinks(resolved); err == nil {
			realClean := filepath.Clean(realPath)
			if err := checkProtected(p, realClean); err != nil {
				return nil, nil, err
			}
		}
		effective = append(effective, resolved)
	}
	return effective, warnings, nil
}

// ValidateExclusions is ResolveExclusions for the caller that only needs the
// refusal: a stale entry is a warning there, so it does not refuse.
func ValidateExclusions(paths []string) error {
	_, _, err := ResolveExclusions(paths)
	return err
}

// protectedTrees are what will run on this host after a reboot or a login. The
// file layer skips them and everything else keeps reading them.
var protectedTrees = []string{
	"/etc/systemd", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily",
	"/etc/cron.weekly", "/etc/cron.monthly", "/var/spool/cron", "/etc/profile.d",
	"/etc/udev/rules.d", "/etc/update-motd.d", "/etc/apt/apt.conf.d",
	"/etc/pam.d", "/etc/sudoers.d", "/root/.ssh", "/etc/profile",
	"/etc/bash.bashrc", "/etc/environment",
	"/etc/ssh", "/etc/ssh/sshd_config.d",
	"/etc/NetworkManager/dispatcher.d", "/etc/polkit-1/rules.d",
	// macOS persistence & system locations (case-folded with /System/Volumes/Data stripped on darwin).
	"/Library/LaunchDaemons", "/Library/LaunchAgents",
	"/Library/Application Support/CAU", "/Library/Extensions",
	"/Library/SystemExtensions", "/Library/StartupItems", "/Library/Security",
	"/private/etc", "/etc/paths", "/etc/paths.d", "/etc/zshrc", "/etc/bashrc",
	"/etc/crontab", "/etc/periodic", "/var/at/tabs", "/private/var/at/tabs",
}

// windowsProtectedRelTrees are OS and persistence subtrees relative to a
// Windows drive root (matched case-insensitively with forward slashes).
var windowsProtectedRelTrees = []string{
	"windows",
	"program files",
	"program files (x86)",
	"programdata/microsoft/windows/start menu/programs/startup",
	"programdata/cau",
}

func checkProtectedExclusion(orig, candidate, goos, sep string) error {
	if goos == "windows" {
		norm := strings.ToLower(strings.ReplaceAll(candidate, `\`, "/"))
		if strings.HasPrefix(norm, "//./") || strings.HasPrefix(norm, "//?/globalroot") || strings.HasPrefix(norm, "//?/volume{") {
			return fmt.Errorf("exclude %q uses a Windows device namespace, GLOBALROOT, or volume path and cannot be exempted", orig)
		}
		norm = strings.TrimPrefix(norm, "//?/")
		if strings.HasPrefix(norm, "globalroot/") || norm == "globalroot" || strings.HasPrefix(norm, "volume{") {
			return fmt.Errorf("exclude %q uses a Windows GLOBALROOT or volume path and cannot be exempted", orig)
		}
		if rest, ok := strings.CutPrefix(norm, "unc/"); ok {
			parts := strings.Split(strings.Trim(rest, "/"), "/")
			if len(parts) <= 2 {
				return fmt.Errorf("exclude %q would exclude everything: that is an off switch, not a setting", orig)
			}
			return nil
		}
		if rest, ok := strings.CutPrefix(norm, "//"); ok {
			parts := strings.Split(strings.Trim(rest, "/"), "/")
			if len(parts) <= 2 {
				return fmt.Errorf("exclude %q would exclude everything: that is an off switch, not a setting", orig)
			}
			return nil
		}
		norm = strings.TrimRight(norm, "/")
		if norm == "" || (len(norm) == 2 && norm[1] == ':' && norm[0] >= 'a' && norm[0] <= 'z') {
			return fmt.Errorf("exclude %q would exclude everything: that is an off switch, not a setting", orig)
		}
		if len(norm) >= 3 && norm[1] == ':' && norm[2] == '/' {
			rel := norm[3:]
			for _, tree := range windowsProtectedRelTrees {
				if rel == tree || strings.HasPrefix(rel, tree+"/") || strings.HasPrefix(tree, rel+"/") {
					return fmt.Errorf("exclude %q is a system tree the persistence audit reads: it cannot be exempted", orig)
				}
			}
		}
		return nil
	}
	if candidate == sep {
		return fmt.Errorf("exclude %q would exclude everything: that is an off switch, not a setting", orig)
	}
	checkCand := candidate
	if goos == "darwin" {
		lower := strings.ToLower(candidate)
		if lower == "/system/volumes/data" {
			return fmt.Errorf("exclude %q would exclude everything: that is an off switch, not a setting", orig)
		}
		if rest, ok := strings.CutPrefix(lower, "/system/volumes/data/"); ok {
			checkCand = "/" + rest
		} else {
			checkCand = lower
		}
	}
	for _, protected := range protectedTrees {
		p := protected
		if goos == "darwin" {
			p = strings.ToLower(protected)
		}
		if checkCand == p ||
			strings.HasPrefix(checkCand, p+sep) ||
			strings.HasPrefix(p, checkCand+sep) {
			return fmt.Errorf("exclude %q is a system tree the persistence audit reads: it cannot be exempted", orig)
		}
	}
	return nil
}

// parseConfig reads key = value lines. '#' starts a comment.
func parseConfig(r io.Reader) (Config, error) {
	var cfg Config
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = text[:i]
		}
		text = strings.TrimSpace(text)
		if text == "" {
			continue
		}
		key, value, ok := strings.Cut(text, "=")
		if !ok {
			return cfg, fmt.Errorf("line %d: expected key = value", line)
		}
		key = strings.ToLower(strings.TrimSpace(key))
		value = strings.TrimSpace(value)
		if err := cfg.set(key, value); err != nil {
			return cfg, fmt.Errorf("line %d: %w", line, err)
		}
	}
	if err := sc.Err(); err != nil {
		return cfg, err
	}
	return cfg, nil
}

func (c *Config) set(key, value string) error {
	boolean := func(dst **bool) error {
		b, err := strconv.ParseBool(value)
		if err != nil {
			return fmt.Errorf("%s: %q is not a boolean", key, value)
		}
		*dst = &b
		return nil
	}
	switch key {
	case "siem":
		c.SIEM = value
	case "siem-user":
		c.SIEMUser = value
	case "siem-password-env":
		c.SIEMPasswordEnv = value
	case "siem-ca":
		c.SIEMCA = value
	case "siem-cert-pin":
		for _, p := range strings.Split(value, ",") {
			if p = strings.TrimSpace(p); p != "" {
				c.SIEMCertPins = append(c.SIEMCertPins, p)
			}
		}
	case "siem-insecure":
		var b *bool
		if err := boolean(&b); err != nil {
			return err
		}
		c.SIEMInsecure = *b
	case "respond":
		switch value {
		case "stop", "kill", "none", "":
			c.Respond = value
		default:
			return fmt.Errorf("respond: %q is not stop, kill or none", value)
		}
	case "quarantine":
		return boolean(&c.Quarantine)
	case "block-exe":
		return boolean(&c.BlockExe)
	case "netblock":
		return boolean(&c.Netblock)
	case "report-only":
		return boolean(&c.ReportOnly)
	case "quarantine-store":
		c.QuarantineStore = value
	case "exclude":
		for _, p := range strings.Split(value, ",") {
			if p = strings.TrimSpace(p); p != "" {
				c.ExcludePaths = append(c.ExcludePaths, p)
			}
		}
	case "feed":
		c.Feed = value
	default:
		c.Unknown = append(c.Unknown, key)
	}
	return nil
}

// SIEMURL turns a configured address into the API base URL the forwarder wants.
// An address with a scheme is taken as given; anything else becomes https with
// the manager's default port, so "10.0.0.5" is enough to configure forwarding.
func SIEMURL(addr string) string {
	addr = strings.TrimSpace(addr)
	if addr == "" {
		return ""
	}
	if strings.Contains(addr, "://") {
		return strings.TrimRight(addr, "/")
	}
	if !hasPort(addr) {
		addr = joinHostPort(addr, DefaultSIEMPort)
	}
	return "https://" + addr
}

// hasPort reports whether addr already carries a port, handling the bracketed
// IPv6 form. A bare IPv6 address has colons but no port, which is why this is
// not just a check for ':'.
func hasPort(addr string) bool {
	if strings.HasPrefix(addr, "[") {
		return strings.Contains(addr[strings.LastIndexByte(addr, ']')+1:], ":")
	}
	return strings.Count(addr, ":") == 1
}

// joinHostPort brackets a bare IPv6 address. net.JoinHostPort is not used so
// this package pulls in no networking.
func joinHostPort(host, port string) string {
	if strings.Contains(host, ":") && !strings.HasPrefix(host, "[") {
		return "[" + host + "]:" + port
	}
	return host + ":" + port
}

// CheckFile reports whether a file is safe for the agent to believe.
//
// Each rule closes a way to change what the agent reads without changing the
// file it checked:
//
//   - A symlink is refused because the target can be repointed afterwards, and
//     because the link may lead somewhere the agent would not have looked.
//   - A non-regular file is refused: a fifo or device hands back whatever its
//     writer chooses, and can block the reader for as long as it likes.
//   - Group- or world-writable is refused, since that is a standing invitation
//     to rewrite the contents later.
//   - An owner other than root or the agent's own user is refused, because that
//     user can rewrite it at will.
//
// The directory holding the file is checked for the same write bits: being able
// to replace a file is as good as being able to edit it.
func CheckFile(path string) error {
	info, err := os.Lstat(path)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnsafePath, path, err)
	}
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink, whose target can be repointed after this check", ErrUnsafePath, path)
	}
	return checkFileInfo(path, info)
}

// checkFileInfo verifies type, mode and owner on an already-obtained
// FileInfo — from an open descriptor when the caller opened first with
// O_NOFOLLOW (LoadConfig), or from Lstat in CheckFile. The directory check
// is by path and therefore best-effort: a directory swapped after the check
// is the residual the file-descriptor checks cannot close.
func checkFileInfo(path string, info os.FileInfo) error {
	if info.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("%w: %s is a symlink, whose target can be repointed after this check", ErrUnsafePath, path)
	}
	if !info.Mode().IsRegular() {
		return fmt.Errorf("%w: %s is not a regular file", ErrUnsafePath, path)
	}
	if err := checkWritable(path, info); err != nil {
		return err
	}
	dir := filepath.Dir(path)
	dinfo, err := os.Stat(dir)
	if err != nil {
		return fmt.Errorf("%w: %s: %v", ErrUnsafePath, dir, err)
	}
	// A sticky directory (/tmp) lets only the owner replace their own file, so
	// the write bits there do not mean what they mean elsewhere.
	if dinfo.Mode()&os.ModeSticky == 0 {
		if err := checkWritable(dir, dinfo); err != nil {
			return err
		}
	}
	return nil
}

// checkWritable refuses a path that someone other than the agent's own identity
// could rewrite.
//
// World-writable is always wrong. Group-writable is only refused when the agent
// is running as root, which is how it runs in production: a group-writable file
// under /etc is a way for a non-root group member to change what root believes.
// Run as an ordinary user — a developer, a test, a per-user install — the
// agent's own files routinely sit in a 0775 home or temp directory whose group
// is that user's private group, and on a distribution with a umask of 002 that
// is simply what a directory looks like. Refusing those would make the check
// unusable without making a single host safer, so the strict rule is applied
// exactly where it buys something.
func checkWritable(path string, info os.FileInfo) error {
	if handled, err := checkPlatformWritable(path, info); handled {
		return err
	}
	perm := info.Mode().Perm()
	if perm&0o002 != 0 {
		return fmt.Errorf("%w: %s is world-writable (mode %04o)", ErrUnsafePath, path, perm)
	}
	root := os.Geteuid() == 0
	if root && perm&0o020 != 0 {
		return fmt.Errorf("%w: %s is group-writable (mode %04o), so a non-root group member can change what the agent reads", ErrUnsafePath, path, perm)
	}
	uid, ok := ownerUID(info)
	if !ok {
		return nil // an OS that does not report an owner; the mode checks stand
	}
	if uid != 0 && uid != uint32(os.Geteuid()) {
		return fmt.Errorf("%w: %s is owned by uid %d, which is neither root nor this process", ErrUnsafePath, path, uid)
	}
	return nil
}
