package persist

import (
	"bytes"
	"context"
	"errors"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/s-b-repo/cau/internal/nativecmd"
	"github.com/s-b-repo/cau/internal/parallel"
	"github.com/s-b-repo/cau/internal/safefs"
)

const (
	maxLaunchJobsPerRoot = 512
	maxMacUsers          = 64
)

func macUserHomes() ([]string, []string) {
	if os.Geteuid() != 0 {
		home, err := os.UserHomeDir()
		if err != nil || home == "" {
			return nil, []string{"current account LaunchAgents"}
		}
		return []string{home}, nil
	}
	entries, err := os.ReadDir("/Users")
	if err != nil {
		return nil, []string{macFDANote("/Users", err)}
	}
	var homes []string
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || strings.EqualFold(name, "Shared") || strings.EqualFold(name, "Guest") {
			continue
		}
		if entry.Type()&os.ModeSymlink != 0 || !entry.IsDir() {
			continue
		}
		homes = append(homes, filepath.Join("/Users", name))
		if len(homes) >= maxMacUsers {
			break
		}
	}
	return homes, nil
}

func macFDANote(path string, err error) string {
	if errors.Is(err, fs.ErrPermission) {
		return path + " (permission denied; grant Full Disk Access to read)"
	}
	return path
}

func readNativeStartup(ctx context.Context) startupSnapshot {
	result := startupSnapshot{source: "macos-launchd-plists"}
	dirs := []string{"/Library/LaunchDaemons", "/Library/LaunchAgents"}
	homes, homeInc := macUserHomes()
	result.incomplete = append(result.incomplete, homeInc...)
	for _, home := range homes {
		dirs = append(dirs, filepath.Join(home, "Library", "LaunchAgents"))
	}
	for _, path := range dirs {
		rows, incomplete := launchdDirectory(ctx, path)
		result.entries = append(result.entries, rows...)
		result.incomplete = append(result.incomplete, incomplete...)
	}
	// Inspect StartupItems, kexts, SystemExtensions, SecurityAgentPlugins, and ScriptingAdditions.
	for _, bundleDir := range []struct {
		path      string
		technique string
	}{
		{"/Library/StartupItems", "T1037.005"},
		{"/Library/Extensions", "T1547.006"},
		{"/Library/SystemExtensions", "T1547.006"},
		{"/Library/Security/SecurityAgentPlugins", "T1556"},
		{"/Library/ScriptingAdditions", "T1546"},
	} {
		rows, inc := macDirListing(bundleDir.path, bundleDir.technique)
		result.entries = append(result.entries, rows...)
		result.incomplete = append(result.incomplete, inc...)
	}
	// Audit macOS shell startup scripts, paths.d, SSH, PAM, sudoers, periodic, and cron.
	rcFiles := []string{"/etc/profile", "/etc/zshrc", "/etc/bashrc", "/etc/crontab", "/etc/ssh/sshd_config"}
	for _, home := range homes {
		for _, name := range []string{".zshrc", ".zprofile", ".bash_profile", ".bashrc", ".profile"} {
			rcFiles = append(rcFiles, filepath.Join(home, name))
		}
		for _, sshName := range []string{"authorized_keys", "config"} {
			rcFiles = append(rcFiles, filepath.Join(home, ".ssh", sshName))
		}
	}
	for _, rc := range rcFiles {
		tech := "T1546.004"
		switch {
		case strings.HasSuffix(rc, "/crontab"):
			tech = "T1053.003"
		case strings.HasSuffix(rc, "/authorized_keys"):
			tech = "T1098.004"
		case strings.Contains(rc, "/.ssh/") || strings.HasSuffix(rc, "/sshd_config"):
			tech = "T1572"
		}
		if rows, inc := readMacTextStartup(rc, tech); len(rows) > 0 || inc != "" {
			result.entries = append(result.entries, rows...)
			if inc != "" {
				result.incomplete = append(result.incomplete, inc)
			}
		}
	}
	for _, dir := range []struct {
		path      string
		technique string
	}{
		{"/var/at/tabs", "T1053.003"},
		{"/etc/periodic/daily", "T1053.003"},
		{"/etc/periodic/weekly", "T1053.003"},
		{"/etc/periodic/monthly", "T1053.003"},
		{"/etc/paths.d", "T1574.007"},
		{"/etc/ssh/sshd_config.d", "T1572"},
		{"/etc/pam.d", "T1556.003"},
		{"/etc/sudoers.d", "T1548.003"},
	} {
		if rows, inc := readMacCronDir(dir.path, dir.technique); len(rows) > 0 || len(inc) > 0 {
			result.entries = append(result.entries, rows...)
			result.incomplete = append(result.incomplete, inc...)
		}
	}
	// Check readability of FDA-gated TCC & Background Task Management databases
	// without failing the whole audit when Full Disk Access is not granted.
	tccPaths := []string{"/Library/Application Support/com.apple.TCC/TCC.db"}
	for _, home := range homes {
		tccPaths = append(tccPaths, filepath.Join(home, "Library", "Application Support", "com.apple.TCC", "TCC.db"))
	}
	for _, db := range tccPaths {
		f, _, err := safefs.OpenNoFollow(db)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			result.incomplete = append(result.incomplete, macFDANote(db, err))
			continue
		}
		_ = f.Close()
	}
	return result
}

func macDirListing(dirPath, technique string) ([]nativeStartup, []string) {
	entries, err := os.ReadDir(dirPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{macFDANote(dirPath, err)}
	}
	var rows []nativeStartup
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		full := filepath.Join(dirPath, name)
		rows = append(rows, nativeStartup{
			Path:       full,
			Technique:  technique,
			Executable: full,
			Command:    full,
		})
		if len(rows) >= maxLaunchJobsPerRoot {
			break
		}
	}
	return rows, nil
}

func readMacTextStartup(path, technique string) ([]nativeStartup, string) {
	f, info, err := safefs.OpenNoFollow(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, ""
	}
	if err != nil {
		if errors.Is(err, fs.ErrPermission) {
			return nil, macFDANote(path, err)
		}
		return nil, ""
	}
	defer f.Close()
	if !info.Mode().IsRegular() {
		return nil, ""
	}
	data, err := safefs.ReadAll(f, info, maxFileBytes)
	if err != nil {
		return nil, path
	}
	var out []nativeStartup
	for line := range strings.Lines(string(data)) {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if len(line) > nativeStartupCommandLimit {
			line = line[:nativeStartupCommandLimit]
		}
		out = append(out, nativeStartup{Path: path, Technique: technique, Command: line})
		if len(out) >= 512 {
			break
		}
	}
	return out, ""
}

func readMacCronDir(dirPath, technique string) ([]nativeStartup, []string) {
	entries, err := os.ReadDir(dirPath)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{macFDANote(dirPath, err)}
	}
	var rows []nativeStartup
	var incomplete []string
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		r, inc := readMacTextStartup(filepath.Join(dirPath, entry.Name()), technique)
		rows = append(rows, r...)
		if inc != "" {
			incomplete = append(incomplete, inc)
		}
	}
	return rows, incomplete
}

func launchdDirectory(ctx context.Context, path string) ([]nativeStartup, []string) {
	root, err := os.OpenRoot(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, []string{path}
	}
	defer root.Close()
	dir, err := root.Open(".")
	if err != nil {
		return nil, []string{path}
	}
	defer dir.Close()
	entries, err := dir.ReadDir(maxLaunchJobsPerRoot + 1)
	var incomplete []string
	if (err != nil && !errors.Is(err, io.EOF)) || len(entries) > maxLaunchJobsPerRoot {
		incomplete = append(incomplete, path)
		entries = entries[:min(len(entries), maxLaunchJobsPerRoot)]
	}
	var names []string
	for _, entry := range entries {
		if !strings.EqualFold(filepath.Ext(entry.Name()), ".plist") {
			continue
		}
		if !entry.Type().IsRegular() {
			incomplete = append(incomplete, filepath.Join(path, entry.Name()))
			continue
		}
		names = append(names, entry.Name())
	}
	rows := make([]nativeStartup, len(names))
	parallel.For(len(names), 4, func(i int) {
		if ctx.Err() == nil {
			rows[i] = launchJob(ctx, root, path, names[i])
		}
	})
	valid := rows[:0]
	for i, row := range rows {
		if row.Path == "" {
			incomplete = append(incomplete, filepath.Join(path, names[i]))
			continue
		}
		valid = append(valid, row)
	}
	return valid, incomplete
}

func launchJob(ctx context.Context, root *os.Root, dir, name string) nativeStartup {
	file, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NONBLOCK|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nativeStartup{}
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return nativeStartup{}
	}
	data, err := safefs.ReadAll(file, info, maxFileBytes)
	if err != nil {
		return nativeStartup{}
	}
	out, warned, err := nativecmd.UnixInput(ctx, bytes.NewReader(data), "/usr/bin/plutil", "-convert", "json", "-o", "-", "-")
	if err != nil || warned {
		return nativeStartup{}
	}
	row, err := parseLaunchJob(out)
	if err != nil {
		return nativeStartup{}
	}
	row.Path = filepath.Join(dir, name)
	if filepath.Base(dir) == "LaunchDaemons" {
		row.Technique = "T1543.004"
	}
	return row
}
