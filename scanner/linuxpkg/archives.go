package linuxpkg

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
)

// Generic archives (.zip, .tar and the gzip/bzip2 tar variants) are a common
// delivery wrapper for a payload plus an install/setup script — "unzip, then run
// ./install.sh". We do not treat an archive as a package, but we do pull out the
// scripts it carries (anything with a shell shebang, or named like an installer)
// and run the shared vectors over them, so a curl|bash in a bundled setup.sh is
// caught whether it arrives loose or zipped.

var magicZip = []byte("PK\x03\x04")

func isZip(data []byte) bool { return bytes.HasPrefix(data, magicZip) }

// isPlainTar reports whether data is an uncompressed tar that is NOT one of the
// package tars handled earlier (arch/docker). safefs.IsTarHeader answers the
// magic question for both the compressed and the uncompressed path, and the
// standard reader then confirms one valid header rather than trusting the
// magic alone.
func isPlainTar(data []byte) bool {
	if !safefs.IsTarHeader(data) {
		return false
	}
	_, err := tar.NewReader(bytes.NewReader(data)).Next()
	return err == nil
}

// isGenericArchive matches .zip and uncompressed tar wrappers that were not
// already claimed by a more specific package format. The compressed forms are
// decided in detectAndUnwrap, which decompresses a bounded prefix once and
// reuses it: compress/bzip2 sizes its tables from the stream's level byte (100
// KiB per level), so a whole-stream read costs megabytes whether the stream is a
// package or a KDE help index, and a scan meets far more of the second.
func isGenericArchive(data []byte) bool {
	return isZip(data) || isPlainTar(data)
}

// looksLikeInstaller reports whether a member name is a bundled install/setup
// script worth scanning.
func looksLikeInstaller(name string) bool {
	base := strings.ToLower(name[strings.LastIndexByte(name, '/')+1:])
	if strings.HasSuffix(base, ".sh") || strings.HasSuffix(base, ".bash") {
		return true
	}
	switch base {
	case "install", "setup", "configure", "postinstall", "preinstall", "makefile", "run":
		return true
	}
	return false
}

// have is the body the format was sniffed from, when the sniff already
// decompressed this stream. Using it instead of decompressing again is the
// point: the bzip2 tables are allocated on the first Read, so a second reader
// for the same file is a second copy of them.
func parseArchive(data []byte, have []byte) *container {
	c := &container{format: FormatArchive}
	if isZip(data) {
		c.scanZip(data)
		return c
	}
	body, warn := have, ""
	if body == nil {
		body, warn = decompressAny(data)
	}
	if warn != "" {
		c.warning = joinWarn(c.warning, warn)
	}
	if body == nil {
		return c
	}
	c.extractTarScripts(body, func(name string) (string, bool) {
		if looksLikeInstaller(name) {
			return name, true
		}
		return "", false
	})
	return c
}

// maxZipPrecount bounds the central-directory records zip.NewReader may
// materialise for one bundled archive (see countZipMembersLocal).
const maxZipPrecount = 65536

func (c *container) scanZip(data []byte) {
	// Pre-count the central directory before zip.NewReader materialises one
	// entry per record (mirrors scanner/archive.countZipMembers): a
	// directory claiming millions of records must not allocate them all
	// before the member cap below is consulted. When the pre-count cannot
	// place the directory, zip.NewReader still gets its own attempt.
	if n, located := countZipMembersLocal(data, maxZipPrecount); located && n > maxZipPrecount {
		c.warning = fmt.Sprintf("zip central directory declares at least %d entries, over the %d entry pre-count bound: not opened", n, maxZipPrecount)
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		c.warning = "zip: " + err.Error()
		return
	}
	count := 0
	for _, f := range zr.File {
		if count >= maxMembers || len(c.scripts) >= maxScripts {
			c.warning = joinWarn(c.warning, "zip member cap reached")
			return
		}
		count++
		if f.FileInfo().IsDir() || f.UncompressedSize64 > maxScriptBytes {
			continue
		}
		rc, err := f.Open()
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(rc, maxScriptBytes))
		rc.Close()
		if looksLikeInstaller(f.Name) || bytes.HasPrefix(body, []byte("#!")) {
			c.scripts = append(c.scripts, scriptSource{name: f.Name, body: string(body)})
			c.scriptNames = append(c.scriptNames, f.Name)
		}
	}
}

// countZipMembersLocal counts central-directory records without allocating
// per record, stopping one past capN. It mirrors
// scanner/archive.countZipMembers: locate the end-of-central-directory,
// follow Zip64 saturation through the locator, and count records from both
// plausible directory starts (size-derived and declared offset), taking the
// larger count. located is false when no directory can be placed.
func countZipMembersLocal(b []byte, capN int) (int, bool) {
	eocd := -1
	for i := len(b) - 22; i >= 0; i-- {
		if zipLE32(b, i) == 0x06054b50 && i+22+int(zipLE16(b, i+20)) <= len(b) {
			eocd = i
			break
		}
	}
	if eocd < 0 {
		return 0, false
	}
	end := eocd
	offset := uint64(zipLE32(b, end+16))
	size := uint64(zipLE32(b, end+12))
	entries := uint64(zipLE16(b, end+10))
	if offset == 0xffffffff || size == 0xffffffff || entries == 0xffff {
		loc := end - 20
		if loc >= 0 && zipLE32(b, loc) == 0x07064b50 && zipLE32(b, loc+4) == 0 && zipLE32(b, loc+16) == 1 {
			pos := zipLE64(b, loc+8)
			if len(b) >= 56 && pos <= uint64(len(b)-56) && zipLE32(b, int(pos)) == 0x06064b50 { // audit:ok guarded by len(b) >= 56
				end = int(pos)
				offset = zipLE64(b, end+48)
				size = zipLE64(b, end+40)
			}
		}
	}
	if size > uint64(end) {
		return 0, false
	}
	start := end - int(size)
	n := countZipRecordsLocal(b, start, capN)
	if offset < uint64(start) && n <= capN {
		if m := countZipRecordsLocal(b, int(offset), capN); m > n {
			n = m
		}
	}
	return n, true
}

func countZipRecordsLocal(b []byte, offset, capN int) int {
	n := 0
	for p := offset; p <= len(b)-46; {
		if zipLE32(b, p) != 0x02014b50 {
			break
		}
		step := 46 + int(zipLE16(b, p+28)) + int(zipLE16(b, p+30)) + int(zipLE16(b, p+32))
		if step > len(b)-p {
			break
		}
		p += step
		n++
		if n > capN {
			break
		}
	}
	return n
}

func zipLE16(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off:])
}

func zipLE32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}

func zipLE64(b []byte, off int) uint64 {
	if off < 0 || off+8 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint64(b[off:])
}
