package provenance

import (
	"bytes"
	"context"
	"path/filepath"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/nativecmd"
)

// rpmDBDir returns the RPM database directory under root, or "" if none exists.
func rpmDBDir(root string) string {
	for _, rel := range []string{"usr/lib/sysimage/rpm", "var/lib/rpm"} {
		dir := filepath.Join(root, rel)
		if isDir(dir) {
			return dir
		}
	}
	return ""
}

// loadRPM queries an RPM database read-only through the trusted system `rpm`
// binary (`--noplugins --dbpath <dir> -qa --qf ...`). When the `rpm` binary is
// unavailable or the directory does not contain a readable rpmdb, it returns
// false so Lookup reports State Unsupported cleanly.
func (r *Resolver) loadRPM(dbDir string) bool {
	rpmBin, err := nativecmd.ResolveTrusted("rpm")
	if err != nil { // audit:ok missing rpm binary intentionally falls back to Unsupported provenance
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second) // audit:ok bounded read-only rpmdb query
	defer cancel()
	// Emit one tab-separated record per owned file:
	//   <pkg>\t<version-release>\t<path>\t<hex-digest>\t<flags>
	const qf = `[%{NAME}\t%{VERSION}-%{RELEASE}\t%{FILENAMES}\t%{FILEDIGESTS}\t%{FILEFLAGS}\n]`
	out, _, err := nativecmd.Unix(ctx, rpmBin, "--noplugins", "--dbpath", dbDir, "-qa", "--queryformat", qf)
	if err != nil || len(out) == 0 {
		return false
	}
	forEachLine(out, func(line []byte) bool {
		if len(line) == 0 {
			return true
		}
		parts := bytes.Split(line, []byte{'\t'})
		if len(parts) < 5 {
			return true
		}
		pkgName := strings.TrimSpace(string(parts[0]))
		pkgVer := strings.TrimSpace(string(parts[1]))
		path := bytes.TrimSpace(parts[2])
		digRaw := bytes.TrimSpace(parts[3])
		flags := strings.TrimSpace(string(parts[4]))
		if pkgName == "" || len(path) == 0 {
			return true
		}
		id := r.pkgID(pkgName, pkgVer)
		var dig []byte
		if !r.ownerOnly {
			switch len(digRaw) {
			case 32:
				dig, _ = validHex(digRaw, 16)
			case 64:
				dig, _ = validHex(digRaw, 32)
			}
		}
		// RPMFILE_CONFIG is bit 0 (1) in rpmfileAttrs; RPM prints numeric flags
		// or "(none)". Mark config files as conffile so edits aren't false positives.
		conffile := isRPMConfigFlag(flags)
		return r.insert(path, id, dig, conffile)
	})
	return len(r.pkgs) > 0
}

func isRPMConfigFlag(flags string) bool {
	if flags == "" || flags == "0" || flags == "(none)" {
		return false
	}
	var v uint64
	for i := 0; i < len(flags); i++ {
		c := flags[i]
		if c < '0' || c > '9' {
			return false
		}
		v = v*10 + uint64(c-'0')
	}
	return v&1 != 0 // RPMFILE_CONFIG == 1<<0
}
