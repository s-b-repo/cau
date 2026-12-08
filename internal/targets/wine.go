package targets

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
)

const (
	maxWinePrefixesPerUser = 64
	maxWinePrefixesTotal   = 256
)

// WinePrefix describes one discovered Wine, Proton, Bottles, Lutris, Heroic,
// PlayOnLinux, or CrossOver Windows compatibility prefix.
type WinePrefix struct {
	Path    string `json:"path"`
	RelPath string `json:"rel_path,omitempty"`
	Kind    string `json:"kind"`
	User    string `json:"user,omitempty"`
}

// DiscoverWinePrefixes locates Wine and Proton prefixes across local user
// homes without following symlinks into arbitrary trees.
func DiscoverWinePrefixes(opts Options) []WinePrefix {
	homes := discoverUserHomes(opts)
	seen := make(map[string]bool)
	var out []WinePrefix

	addPrefix := func(absPath, kind, user string, userCount *int) {
		if len(out) >= maxWinePrefixesTotal {
			return
		}
		if userCount != nil && *userCount >= maxWinePrefixesPerUser {
			return
		}
		absPath = filepath.Clean(absPath)
		if !isWinePrefixDir(absPath) {
			return
		}
		canon := canonicalDirKey(absPath)
		if seen[canon] {
			return
		}
		seen[canon] = true
		if userCount != nil {
			*userCount++
		}
		out = append(out, WinePrefix{
			Path:    absPath,
			RelPath: opts.relToHost(absPath),
			Kind:    kind,
			User:    user,
		})
	}

	scanChildren := func(parent, kind, user string, subdir string, userCount *int) {
		entries, err := os.ReadDir(parent)
		if err != nil {
			return
		}
		for _, e := range entries {
			if len(out) >= maxWinePrefixesTotal || (userCount != nil && *userCount >= maxWinePrefixesPerUser) {
				break
			}
			if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			cand := filepath.Join(parent, e.Name())
			if subdir != "" {
				cand = filepath.Join(cand, subdir)
			}
			addPrefix(cand, kind, user, userCount)
		}
	}

	for _, u := range homes {
		count := 0

		// 1) Classic Wine default prefix (~/.wine) and named prefix dirs.
		addPrefix(filepath.Join(u.abs, ".wine"), "wine", u.name, &count)
		scanChildren(filepath.Join(u.abs, ".local/share/wineprefixes"), "wineprefix", u.name, "", &count)
		scanChildren(filepath.Join(u.abs, ".wineprefixes"), "wineprefix", u.name, "", &count)

		// 2) Steam / Proton prefixes (native and Flatpak).
		for _, steamRoot := range []string{
			".local/share/Steam/steamapps/compatdata",
			".steam/steam/steamapps/compatdata",
			".steam/root/steamapps/compatdata",
			".var/app/com.valvesoftware.Steam/.local/share/Steam/steamapps/compatdata",
		} {
			scanChildren(filepath.Join(u.abs, steamRoot), "proton", u.name, "pfx", &count)
		}

		// 3) Bottles (native and Flatpak).
		scanChildren(filepath.Join(u.abs, ".local/share/bottles/bottles"), "bottles", u.name, "", &count)
		scanChildren(filepath.Join(u.abs, ".var/app/com.usebottles.bottles/data/bottles/bottles"), "bottles", u.name, "", &count)

		// 4) Lutris prefixes.
		scanChildren(filepath.Join(u.abs, "Games"), "lutris", u.name, "", &count)
		scanChildren(filepath.Join(u.abs, ".local/share/lutris/prefixes"), "lutris", u.name, "", &count)

		// 5) Heroic Games Launcher prefixes (native and Flatpak).
		for _, heroicRoot := range []string{
			"Games/Heroic/Prefixes/default",
			"Games/Heroic/Prefixes",
			".var/app/com.heroicgameslauncher.hgl/config/heroic/Prefixes/default",
			".var/app/com.heroicgameslauncher.hgl/config/heroic/Prefixes",
		} {
			base := filepath.Join(u.abs, heroicRoot)
			scanChildren(base, "heroic", u.name, "", &count)
			scanChildren(base, "heroic", u.name, "pfx", &count)
		}

		// 6) PlayOnLinux and CrossOver bottles.
		scanChildren(filepath.Join(u.abs, ".PlayOnLinux/wineprefix"), "playonlinux", u.name, "", &count)
		scanChildren(filepath.Join(u.abs, ".cxoffice"), "crossover", u.name, "", &count)
	}

	if opts.IncludeEnvWinePrefix && opts.isLiveHost() {
		if envPfx := strings.TrimSpace(os.Getenv("WINEPREFIX")); envPfx != "" && filepath.IsAbs(envPfx) {
			addPrefix(envPfx, "env", "", nil)
		}
	}

	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// isWinePrefixDir checks that dir is a real non-symlink directory carrying at
// least one standard Wine prefix marker (drive_c, user.reg, or system.reg).
func isWinePrefixDir(dir string) bool {
	fi, err := os.Lstat(dir)
	if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
		return false
	}
	if dc, err := os.Lstat(filepath.Join(dir, "drive_c")); err == nil && dc.IsDir() {
		return true
	}
	for _, reg := range []string{"user.reg", "system.reg"} {
		if rf, err := os.Lstat(filepath.Join(dir, reg)); err == nil && rf.Mode().IsRegular() {
			return true
		}
	}
	return false
}

func canonicalDirKey(dir string) string {
	if resolved, err := filepath.EvalSymlinks(dir); err == nil {
		return filepath.Clean(resolved)
	}
	return filepath.Clean(dir)
}

// WatchDirs returns the high-risk drop zones and startup directories inside a
// Wine prefix that exist on disk. Watching only these directories keeps inotify
// usage and CPU low even on large game prefixes while still catching dropped
// payloads, Startup autoruns, and new drive mappings in real time.
func (p WinePrefix) WatchDirs() []string {
	var cands []string
	cands = append(cands,
		filepath.Join(p.Path, "drive_c", "windows", "Temp"),
		filepath.Join(p.Path, "drive_c", "ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
		filepath.Join(p.Path, "drive_c", "users", "Public"),
		filepath.Join(p.Path, "dosdevices"),
	)
	usersDir := filepath.Join(p.Path, "drive_c", "users")
	if entries, err := os.ReadDir(usersDir); err == nil {
		for _, e := range entries {
			if !e.IsDir() || e.Type()&os.ModeSymlink != 0 {
				continue
			}
			uBase := filepath.Join(usersDir, e.Name())
			cands = append(cands,
				filepath.Join(uBase, "AppData", "Local", "Temp"),
				filepath.Join(uBase, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
				filepath.Join(uBase, "Start Menu", "Programs", "Startup"),
				filepath.Join(uBase, "Downloads"),
				filepath.Join(uBase, "Desktop"),
			)
		}
	}

	seen := make(map[string]bool)
	var out []string
	for _, c := range cands {
		fi, err := os.Lstat(c)
		if err != nil || !fi.IsDir() || fi.Mode()&os.ModeSymlink != 0 {
			continue
		}
		clean := filepath.Clean(c)
		if !seen[clean] {
			seen[clean] = true
			out = append(out, clean)
		}
	}
	sort.Strings(out)
	return out
}

// ResolveDriveMap reads <prefix>/dosdevices/<letter>: symlinks and returns a
// map of lowercase single-letter drive names ("c", "d", ..., "z") to their
// cleaned host directory paths.
func ResolveDriveMap(prefix string) map[string]string {
	if prefix == "" {
		return nil
	}
	dosDir := filepath.Join(prefix, "dosdevices")
	entries, err := os.ReadDir(dosDir)
	if err != nil { // audit:ok prefix without dosdevices returns nil drive map
		return nil
	}
	out := make(map[string]string)
	for _, e := range entries {
		name := strings.ToLower(e.Name())
		if len(name) != 2 || name[1] != ':' || name[0] < 'a' || name[0] > 'z' {
			continue
		}
		full := filepath.Join(dosDir, e.Name())
		target, err := os.Readlink(full)
		if err != nil || target == "" {
			continue
		}
		if !filepath.IsAbs(target) {
			target = filepath.Join(dosDir, target)
		}
		out[name[:1]] = filepath.Clean(target)
	}
	return out
}

// ResolveWinePath translates a Windows drive path (C:\..., D:\..., Z:\...) or
// POSIX path used under Wine/Proton into its real Linux host path, consulting
// <prefix>/dosdevices/ symlinks for arbitrary drive letters (including mapped
// external storage drives).
func ResolveWinePath(tok, prefix string) string {
	tok = strings.Trim(strings.TrimSpace(tok), `"'`)
	if tok == "" {
		return ""
	}
	if strings.HasPrefix(tok, "/") {
		return filepath.Clean(tok)
	}
	if len(tok) >= 3 && tok[1] == ':' && (tok[2] == '\\' || tok[2] == '/') {
		drive := strings.ToLower(tok[:1])
		rest := strings.ReplaceAll(tok[3:], `\`, `/`)
		// Check explicit dosdevices symlink first when prefix is known.
		if prefix != "" {
			if drives := ResolveDriveMap(prefix); len(drives) > 0 {
				if base, ok := drives[drive]; ok && base != "" {
					if base == "/" {
						return filepath.Clean("/" + rest)
					}
					return filepath.Clean(filepath.Join(base, rest))
				}
			}
		}
		switch drive {
		case "z":
			return filepath.Clean("/" + rest)
		case "c":
			if prefix != "" {
				return filepath.Clean(filepath.Join(prefix, "drive_c", rest))
			}
		}
	}
	return ""
}
