package resources

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
)

// maxContentFileBytes bounds a single detection-content file read for digesting
// (rules or signature lists). Bounded so a hostile FIFO or oversized file at a
// resource path cannot block or exhaust memory.
const maxContentFileBytes = 64 << 20

// ContentDigest hashes detection content the same way on both sides of a
// deployment: the build that pins a digest and the agent that checks one.
//
// Files are identified by base name and hashed by content, sorted by base name
// (breaking ties by full path), so the digest of a source tree and the digest
// of its installed copy at /usr/share/cau agree — and disagree when the
// installed rules or signatures are not the ones the binary shipped with. It is
// a freshness check, not an integrity one: the agent's own selftest baseline
// covers whether a file was changed after install, and this answers whether the
// install is current.
func ContentDigest(files []string) (string, error) {
	sorted := append([]string(nil), files...)
	sort.Slice(sorted, func(i, j int) bool {
		bi, bj := filepath.Base(sorted[i]), filepath.Base(sorted[j])
		if bi != bj {
			return bi < bj
		}
		return sorted[i] < sorted[j]
	})
	h := sha256.New()
	for _, f := range sorted {
		data, err := safefs.ReadFile(f, maxContentFileBytes)
		if err != nil {
			return "", fmt.Errorf("read %s: %w", f, err)
		}
		sum := sha256.Sum256(data)
		fmt.Fprintf(h, "%s %s\n", filepath.Base(f), hex.EncodeToString(sum[:]))
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// RuleFiles returns the YARA files under a rules path (a directory or a single
// file), sorted for a stable digest.
func RuleFiles(rulesPath string) ([]string, error) {
	walked := safefs.WalkRoot(rulesPath)
	fi, err := os.Stat(walked)
	if err != nil {
		return nil, err
	}
	if !fi.IsDir() {
		return []string{walked}, nil
	}
	var out []string
	err = filepath.WalkDir(walked, func(p string, d os.DirEntry, err error) error { // audit:ok the root is safefs.WalkRoot, which resolves a symlinked root
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		switch strings.ToLower(filepath.Ext(p)) {
		case ".yar", ".yara":
			out = append(out, p)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Strings(out)
	return out, nil
}
