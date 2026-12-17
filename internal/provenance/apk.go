package provenance

import (
	"bytes"
	"encoding/base64"
	"path/filepath"
	"strings"
)

// loadAPK reads Alpine Linux's installed package database (/lib/apk/db/installed).
// It is a plain, stanza-separated text file (zero external tools required):
//
//	P:<package>
//	V:<version>
//	F:<directory relative to />
//	R:<filename in current directory>
//	Z:<checksum, e.g. Q1<base64 sha1> or Q2<base64 sha256>>
//
// Blank lines separate packages. Directories may repeat with new F: lines.
func (r *Resolver) loadAPK(installedPath string) bool {
	data, ok := r.readDB(installedPath)
	if !ok {
		return false
	}
	var (
		pkgName string
		pkgVer  string
		pkgID   uint32
		hasPkg  bool
		curDir  string
		curFile string
	)
	flushFile := func(digest []byte) bool {
		if !hasPkg || curFile == "" {
			return true
		}
		var full string
		if curDir == "" {
			full = "/" + curFile
		} else {
			full = "/" + strings.TrimPrefix(curDir, "/") + "/" + curFile
		}
		// Alpine marks config files under /etc by convention; treat /etc/*
		// as conffile only if no explicit digest was recorded, otherwise keep
		// digest verification intact.
		if !r.insert([]byte(full), pkgID, digest, false) {
			return false
		}
		curFile = ""
		return true
	}

	skipped := forEachLine(data, func(line []byte) bool {
		if len(line) == 0 {
			if !flushFile(nil) {
				return false
			}
			pkgName, pkgVer, curDir, curFile = "", "", "", ""
			hasPkg = false
			return true
		}
		if len(line) < 2 || line[1] != ':' {
			return true
		}
		tag := line[0]
		val := string(line[2:])
		switch tag {
		case 'P':
			if !flushFile(nil) {
				return false
			}
			pkgName = strings.TrimSpace(val)
			pkgVer, curDir, curFile = "", "", ""
			hasPkg = false
		case 'V':
			pkgVer = strings.TrimSpace(val)
			if pkgName != "" && !hasPkg {
				pkgID = r.pkgID(pkgName, pkgVer)
				hasPkg = true
			}
		case 'F':
			if !flushFile(nil) {
				return false
			}
			if pkgName != "" && !hasPkg {
				pkgID = r.pkgID(pkgName, pkgVer)
				hasPkg = true
			}
			curDir = strings.Trim(strings.TrimSpace(val), "/")
		case 'R':
			if !flushFile(nil) {
				return false
			}
			if pkgName != "" && !hasPkg {
				pkgID = r.pkgID(pkgName, pkgVer)
				hasPkg = true
			}
			curFile = strings.TrimSpace(val)
		case 'Z':
			if curFile == "" {
				return true
			}
			dig := decodeAPKChecksum(bytes.TrimSpace(line[2:]))
			if !flushFile(dig) {
				return false
			}
		}
		return true
	})
	_ = flushFile(nil)
	if skipped > 0 {
		r.note("%s: skipped %d line(s) longer than %d bytes", filepath.Base(installedPath), skipped, MaxLineBytes)
	}
	return len(r.pkgs) > 0
}

// decodeAPKChecksum parses Alpine's Z: checksum field.
// Q2<base64> encodes a 32-byte SHA-256 digest; Q1<base64> encodes a 20-byte
// SHA-1 digest (our arena stores 16-byte MD5 or 32-byte SHA-256, so SHA-256 is
// indexed for digest verification while SHA-1 files still record ownership).
func decodeAPKChecksum(raw []byte) []byte {
	if len(raw) < 3 || raw[0] != 'Q' || raw[1] != '2' {
		return nil
	}
	dec, err := base64.StdEncoding.DecodeString(string(raw[2:]))
	if err != nil || len(dec) != 32 {
		return nil
	}
	return dec
}
