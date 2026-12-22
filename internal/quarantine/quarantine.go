// Package quarantine is the OSS engine's honest vault for files a scan flags.
//
// The console ships full response (kill, isolate, roll back) by design; the
// OSS analyst still needs somewhere to put a found file so it is off the live
// path but not destroyed. This package is that somewhere: a directory-backed
// store with an integrity-checked restore.
//
// Two properties matter and are enforced here:
//
//   - Neutralization. A stored file is XOR-masked with a per-entry random key.
//     The vault therefore never holds a runnable PE/ELF on disk, and a scanner
//     pointed at the vault (including this one) does not re-flag its own
//     quarantine. The mask is reversible and its key lives in the index, so
//     this is obfuscation for safety, never encryption for secrecy — the
//     doc.go comment says so plainly.
//
//   - Integrity-checked restore. Every entry records the SHA-256 of the
//     original bytes and of the masked blob. Restore verifies the blob digest
//     before unmasking and the unmasked digest before writing, so a vault that
//     was corrupted or tampered with fails closed instead of writing wrong
//     bytes back onto the live path.
//
// The daemon and the CLI are separate processes sharing one store, so index
// updates hold a file lock: an entry is the only key to its blob and the
// original is gone once it is stored, so a lost update is lost data. Index
// writes are atomic (temp file + rename) so a crash mid-write leaves the
// previous index intact, and readers need no lock.
package quarantine

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/safefs"
)

// indexName is the JSON index at the root of the store; blobSubdir holds the
// masked file bodies, one per entry, named by entry ID.
const (
	indexName  = "index.json"
	lockName   = "index.lock"
	blobSubdir = "blobs"

	// indexVersion lets a future format change be detected rather than
	// mis-parsed. Bumped only on an incompatible layout change.
	indexVersion = 1

	// maxEntrySize caps a single quarantined file at 256 MiB. The vault holds
	// samples, not disk images; together with in-place XOR masking this bounds
	// peak memory to ~256 MiB instead of multi-gigabyte allocations.
	maxEntrySize = 256 << 20
)

// Errors a caller can branch on.
var (
	// ErrNotFound is returned when no entry has the requested ID.
	ErrNotFound = errors.New("quarantine: entry not found")
	// ErrIntegrity is returned when a stored blob's digest does not match what
	// the index recorded, or an unmasked restore does not reproduce the
	// original digest. The operation is abandoned; nothing is written back.
	ErrIntegrity = errors.New("quarantine: integrity check failed")
	// ErrExists is returned by Restore when the destination already exists and
	// overwrite was not requested, so a restore never clobbers a live file.
	ErrExists = errors.New("quarantine: destination already exists")
	// ErrTooLarge is returned when a file exceeds maxEntrySize.
	ErrTooLarge = errors.New("quarantine: file exceeds the entry size cap")
	// ErrSafeRemovalUnavailable means the platform can keep a vault copy
	// but has no backend that can remove the verified file safely.
	ErrSafeRemovalUnavailable = errors.New("quarantine: safe original removal is unavailable on this platform")
	// ErrPathChanged is returned when the path no longer names the file whose
	// bytes were read into the vault. Nothing is unlinked: the bytes stored came
	// from one file and the name now points at another, so removing it would
	// destroy whatever an attacker put there instead.
	ErrPathChanged = errors.New("quarantine: the path no longer names the file that was read")
)

// Entry is one quarantined file's record. It is the public, JSON-serialized
// shape of a vault row; the mask Key is included because the vault's threat
// model is "off the live path, not runnable", not "secret from the operator".
type Entry struct {
	// ID is the vault-unique identifier (also the blob filename): 32 hex chars
	// of randomness, so it never collides and never leaks the original name.
	ID string `json:"id"`
	// OriginalPath is the absolute path the file was quarantined from.
	OriginalPath string `json:"original_path"`
	// ThreatName is the detection label that led to quarantine (free-form;
	// "manual" when an operator quarantined without a verdict).
	ThreatName string `json:"threat_name"`
	// Size is the original file size in bytes.
	Size int64 `json:"size"`
	// Mode is the original file's permission bits, restored with the file.
	Mode os.FileMode `json:"mode"`
	// SHA256 is the lowercase-hex digest of the original bytes.
	SHA256 string `json:"sha256"`
	// StoredSHA256 is the digest of the masked blob as written to the vault;
	// Verify recomputes it to detect at-rest corruption or tampering.
	StoredSHA256 string `json:"stored_sha256"`
	// Key is the XOR mask (lowercase hex). Its length is the mask period.
	Key string `json:"key"`
	// QuarantinedAt is when the entry was written (UTC, RFC 3339).
	QuarantinedAt time.Time `json:"quarantined_at"`
}

// index is the on-disk document.
type index struct {
	Version int     `json:"version"`
	Entries []Entry `json:"entries"`
}

// Store is a directory-backed quarantine vault. Open it, operate, done.
type Store struct {
	dir string
}

// Open opens (creating if necessary) the vault rooted at dir. The directory
// and its blob subdirectory are created 0700; a fresh vault gets an empty
// index. Open fails if dir exists as a non-directory, or if an existing index
// is unreadable or from an incompatible version.
func Open(dir string) (*Store, error) {
	if dir == "" {
		return nil, errors.New("quarantine: empty store directory")
	}
	if err := os.MkdirAll(filepath.Join(dir, blobSubdir), 0o700); err != nil {
		return nil, fmt.Errorf("quarantine: create store: %w", err)
	}
	if err := restrictVaultDirACL(dir); err != nil {
		return nil, fmt.Errorf("quarantine: restrict store ACL: %w", err)
	}
	s := &Store{dir: dir}
	err := s.withLock(func() error {
		// Touch the index so a fresh vault is well-formed on disk and subsequent
		// reads do not have to special-case "no index yet".
		if _, err := os.Stat(s.indexPath()); errors.Is(err, os.ErrNotExist) {
			return s.writeIndex(&index{Version: indexVersion})
		} else if err != nil {
			return fmt.Errorf("quarantine: stat index: %w", err)
		}
		// Validate the existing index eagerly so Open is the single place a
		// corrupt or future-version vault is reported.
		_, err := s.readIndex()
		return err
	})
	if err != nil {
		return nil, err
	}
	return s, nil
}

// withLock runs fn holding the store's index lock.
func (s *Store) withLock(fn func() error) error {
	unlock, err := lockFile(filepath.Join(s.dir, lockName))
	if err != nil {
		return fmt.Errorf("quarantine: lock index: %w", err)
	}
	defer unlock()
	return fn()
}

func (s *Store) indexPath() string         { return filepath.Join(s.dir, indexName) }
func (s *Store) blobPath(id string) string { return filepath.Join(s.dir, blobSubdir, id) }

// Dir returns the store's root directory.
func (s *Store) Dir() string { return s.dir }

// Quarantine moves the file at path into the vault and returns its entry. The
// original bytes are read, masked, and written to the vault; on success the
// original is removed unless keepOriginal is set. A failure at any step leaves
// the original in place and writes nothing to the index.
//
// A final-component symlink is resolved to the file it names, so a file a scan
// reached through a link is quarantined as that file and the entry records it,
// rather than refused and left in place.
func (s *Store) Quarantine(path, threatName string, keepOriginal bool) (Entry, error) {
	return s.quarantine(path, threatName, keepOriginal, "")
}

// QuarantineVerified moves the file only if the bytes read into the vault
// match the SHA-256 from the detection that authorized the move.
func (s *Store) QuarantineVerified(path, threatName, sha256 string) (Entry, error) {
	if sha256 == "" {
		return Entry{}, fmt.Errorf("quarantine: scan digest required")
	}
	return s.quarantine(path, threatName, false, sha256)
}

func (s *Store) quarantine(path, threatName string, keepOriginal bool, expectedSHA256 string) (Entry, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return Entry{}, fmt.Errorf("quarantine: resolve path: %w", err)
	}
	if err := validateWindowsTargetPath(abs, runtime.GOOS); err != nil {
		return Entry{}, fmt.Errorf("quarantine: unsafe path %s: %w", abs, err)
	}
	// A scan follows symlinks, so the file it flags is often named by a link
	// and the link is what a no-follow read refuses. The link is resolved here
	// so the vault takes the bytes the detection was about, and the entry names
	// the file itself.
	abs, err = resolveQuarantinePath(abs)
	if err != nil {
		return Entry{}, err
	}
	source, err := openQuarantineSource(abs, !keepOriginal)
	if err != nil {
		return Entry{}, fmt.Errorf("quarantine: open %s: %w", abs, err)
	}
	defer source.close()
	info, err := source.file.Stat()
	if err != nil {
		return Entry{}, fmt.Errorf("quarantine: stat %s: %w", abs, err)
	}
	if !info.Mode().IsRegular() {
		return Entry{}, fmt.Errorf("quarantine: %s: %w", abs, safefs.ErrNotRegular)
	}
	if info.Size() > maxEntrySize {
		return Entry{}, ErrTooLarge
	}
	data, err := safefs.ReadAll(source.file, info, maxEntrySize)
	if errors.Is(err, safefs.ErrTooLarge) {
		return Entry{}, ErrTooLarge
	}
	if err != nil {
		return Entry{}, fmt.Errorf("quarantine: read %s: %w", abs, err)
	}
	orig := sha256.Sum256(data)
	digest := hex.EncodeToString(orig[:])
	if expectedSHA256 != "" && digest != expectedSHA256 {
		return Entry{}, fmt.Errorf("%w: %s differs from its scan digest", ErrPathChanged, abs)
	}

	id, err := randomHex(16)
	if err != nil {
		return Entry{}, err
	}
	key, err := randomBytes(32)
	if err != nil {
		return Entry{}, err
	}

	size := int64(len(data))
	xorMaskInPlace(data, key)
	stored := sha256.Sum256(data)

	if err := writeFileAtomic(s.blobPath(id), data, 0o600, false); err != nil {
		return Entry{}, fmt.Errorf("quarantine: write blob: %w", err)
	}

	e := Entry{
		ID:            id,
		OriginalPath:  abs,
		ThreatName:    threatName,
		Size:          size,
		Mode:          info.Mode().Perm(),
		SHA256:        digest,
		StoredSHA256:  hex.EncodeToString(stored[:]),
		Key:           hex.EncodeToString(key),
		QuarantinedAt: time.Now().UTC(),
	}

	if err := s.appendEntry(e); err != nil {
		// Roll back the orphaned blob so a failed index write leaves no litter.
		_ = os.Remove(s.blobPath(id))
		return Entry{}, err
	}

	if !keepOriginal {
		if err := removeOriginal(source, info, size, orig); err != nil {
			// The vault copy is committed; report the removal failure so the
			// operator knows the live copy is still there, but do not unwind
			// the vault entry (that would lose the only integrity-checked copy).
			return e, fmt.Errorf("quarantine: stored %s but could not remove original: %w", id, err)
		}
	}
	return e, nil
}

// removeOriginal is replaced by the integration test that changes the source
// after the vault copy is committed.
var removeOriginal = (*quarantineSource).remove

// sameFile reports whether fi describes the file that was read: the same inode
// on the same device, the size the read actually returned, and an untouched
// modification time. A name swapped for a link, a hard link to another file, or
// a rewrite in place all fail one of those.
func sameFile(fi, read os.FileInfo, size int64) bool {
	if !fi.Mode().IsRegular() {
		return false
	}
	return os.SameFile(fi, read) && fi.Size() == size && fi.ModTime().Equal(read.ModTime())
}

func verifySourceBytes(f *os.File, path string, size int64, digest [sha256.Size]byte) error {
	hash := sha256.New()
	n, err := io.Copy(hash, io.NewSectionReader(f, 0, size+1))
	if err != nil {
		return err
	}
	if n != size || !bytes.Equal(hash.Sum(nil), digest[:]) {
		return fmt.Errorf("%w: %s changed before removal", ErrPathChanged, path)
	}
	return nil
}

// Some Unix platforms expose /etc through a system symlink.
var osConfigPath = func() string {
	if path, err := filepath.EvalSymlinks("/etc"); err == nil {
		return path
	}
	return "/etc"
}()

// resolveQuarantinePath returns the path whose bytes the vault will store: the
// path itself, or the file it names when the final component is a symlink.
// Refusing the link instead would leave the file the detection was about in
// place — auto-quarantine would warn and continue, and the requested prevention
// would not have happened.
//
// The link is resolved before the read, because the read is deliberately a
// no-follow one: a path reached through a link is quarantined as its target,
// and only the target is ever unlinked. A link that resolves nowhere fails
// loudly rather than silently quarantining nothing.
//
// Resolving a link is also the one way a path under a writable directory can
// name /etc, so the target is checked against the same system-configuration
// policy the correlation layer applies before it will ask for a quarantine:
// a cron table, PAM stack or sudoers fragment is never moved out of /etc by
// machine, however it was reached.
// protectedSystemPrefixes are OS trees that automated quarantine must never
// remove files from, even when reached through a symlink under a writable path.
var protectedSystemPrefixes = []string{
	"/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/proc", "/sys", "/dev",
}

func isProtectedQuarantinePath(path string) bool {
	return isProtectedQuarantinePathForOS(path, runtime.GOOS)
}

func isProtectedQuarantinePathForOS(path, goos string) bool {
	switch goos {
	case "windows":
		norm := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
		if strings.HasPrefix(norm, "//./") || strings.HasPrefix(norm, "//?/globalroot") || strings.HasPrefix(norm, "//?/volume{") {
			return true
		}
		norm = strings.TrimPrefix(norm, "//?/")
		if strings.HasPrefix(norm, "globalroot/") || norm == "globalroot" || strings.HasPrefix(norm, "volume{") {
			return true
		}
		if len(norm) >= 3 && norm[1] == ':' && norm[2] == '/' {
			rel := strings.TrimRight(norm[3:], "/")
			for _, pre := range []string{
				"windows",
				"program files",
				"program files (x86)",
				"programdata/cau",
				"programdata/microsoft/windows/start menu/programs/startup",
				"system volume information",
			} {
				if rel == pre || strings.HasPrefix(rel, pre+"/") {
					return true
				}
			}
		}
		return false
	case "darwin":
		norm := strings.ToLower(strings.ReplaceAll(path, `\`, "/"))
		if norm == "/system/volumes/data" {
			return true
		}
		if rest, ok := strings.CutPrefix(norm, "/system/volumes/data/"); ok {
			norm = "/" + rest
		}
		for _, part := range strings.Split(norm, "/") {
			if part == "launchagents" || part == "launchdaemons" {
				return true
			}
		}
		trimmed := norm
		if !strings.HasSuffix(trimmed, "/") {
			trimmed += "/"
		}
		for _, pre := range []string{
			"/system/", "/library/apple/", "/library/launchdaemons/",
			"/library/launchagents/", "/library/application support/cau/",
			"/library/extensions/", "/library/systemextensions/",
			"/library/startupitems/", "/library/security/",
			"/library/coreservices/", "/private/etc/", "/etc/",
			"/usr/", "/bin/", "/sbin/", "/lib/",
		} {
			if strings.HasPrefix(trimmed, pre) {
				return true
			}
		}
		return false
	default:
		if path == osConfigPath || strings.HasPrefix(path, osConfigPath+string(os.PathSeparator)) {
			return true
		}
		for _, pre := range protectedSystemPrefixes {
			if path == pre || strings.HasPrefix(path, pre+"/") {
				return true
			}
		}
		return false
	}
}

var windowsReservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true, "com5": true,
	"com6": true, "com7": true, "com8": true, "com9": true,
	"lpt1": true, "lpt2": true, "lpt3": true, "lpt4": true, "lpt5": true,
	"lpt6": true, "lpt7": true, "lpt8": true, "lpt9": true,
}

func validateWindowsTargetPath(path, goos string) error {
	if goos != "windows" {
		return nil
	}
	check := strings.ReplaceAll(path, `\`, "/")
	lower := strings.ToLower(check)
	if strings.HasPrefix(lower, "//./") || strings.HasPrefix(lower, "//?/globalroot") || strings.HasPrefix(lower, "//?/volume{") {
		return errors.New("Windows device namespace, GLOBALROOT, and raw volume paths are not permitted")
	}
	check = strings.TrimPrefix(check, "//?/")
	lower = strings.ToLower(check)
	if strings.HasPrefix(lower, "globalroot/") || lower == "globalroot" || strings.HasPrefix(lower, "volume{") {
		return errors.New("Windows GLOBALROOT and raw volume paths are not permitted")
	}
	if rest, ok := strings.CutPrefix(lower, "unc/"); ok {
		check = check[len(check)-len(rest):]
	} else if len(check) >= 2 && check[1] == ':' {
		check = check[2:]
	}
	if strings.Contains(check, ":") {
		return errors.New("alternate data stream syntax is not permitted")
	}
	for _, part := range strings.Split(check, "/") {
		if part == "" || part == "." || part == ".." {
			continue
		}
		trimmed := strings.TrimRight(part, ". ")
		if trimmed == "" {
			continue
		}
		base, _, _ := strings.Cut(trimmed, ".")
		base = strings.TrimRight(base, " ")
		if windowsReservedNames[strings.ToLower(base)] {
			return fmt.Errorf("reserved Windows device name %q is not permitted", part)
		}
	}
	return nil
}

func isOSSystemSymlink(dir string) bool {
	if runtime.GOOS == "windows" {
		return false
	}
	switch filepath.Clean(dir) {
	case "/var", "/tmp", "/etc", "/var/run", "/bin", "/sbin", "/lib", "/lib64":
		return true
	default:
		return false
	}
}

func checkRestoreDestination(dest string) error {
	if err := validateWindowsTargetPath(dest, runtime.GOOS); err != nil {
		return fmt.Errorf("quarantine: unsafe restore destination %s: %w", dest, err)
	}
	abs, err := filepath.Abs(dest)
	if err != nil {
		return fmt.Errorf("quarantine: resolve restore destination: %w", err)
	}
	if fi, lerr := os.Lstat(abs); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
		return fmt.Errorf("quarantine: restore destination %s is a symbolic link", dest)
	}
	if rp, rerr := isWindowsReparsePoint(abs); rerr == nil && rp {
		return fmt.Errorf("quarantine: restore destination %s is a reparse point", dest)
	}
	// Walk existing ancestors upward: refuse restoring through non-OS symlinked
	// or reparse-point parent directories (prevents redirecting restore into
	// /etc, C:\Windows, ~/.ssh, etc. while allowing OS /var or /tmp links).
	dir := filepath.Dir(abs)
	for {
		if !isOSSystemSymlink(dir) {
			if fi, lerr := os.Lstat(dir); lerr == nil && fi.Mode()&os.ModeSymlink != 0 {
				return fmt.Errorf("quarantine: restore destination %s traverses symlinked parent directory %s", dest, dir)
			}
			if rp, rerr := isWindowsReparsePoint(dir); rerr == nil && rp {
				return fmt.Errorf("quarantine: restore destination %s traverses reparse-point parent directory %s", dest, dir)
			}
		}
		if resolved, rerr := filepath.EvalSymlinks(dir); rerr == nil && isProtectedQuarantinePathForOS(resolved, runtime.GOOS) {
			return fmt.Errorf("quarantine: restore destination %s resolves into protected system path %s", dest, resolved)
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			break
		}
		dir = parent
	}
	return nil
}

func resolveQuarantinePath(abs string) (string, error) {
	target, err := filepath.EvalSymlinks(abs)
	if err != nil {
		return "", fmt.Errorf("quarantine: resolve path: %w", err)
	}
	for _, path := range []string{abs, target} {
		if isProtectedQuarantinePath(path) {
			return "", fmt.Errorf("quarantine: %s is system configuration or a system tree, which stays an alert for a human", path)
		}
	}
	return target, nil
}

// Restore writes entry id back to dest. The masked blob's digest is verified
// before unmasking and the unmasked digest before writing, so a corrupted
// vault fails with ErrIntegrity rather than writing wrong bytes. dest is
// written with the entry's recorded mode. If dest exists, Restore returns
// ErrExists unless overwrite is set. An empty dest restores to OriginalPath.
func (s *Store) Restore(id, dest string, overwrite bool) (string, error) {
	e, err := s.find(id)
	if err != nil {
		return "", err
	}
	if dest == "" {
		dest = e.OriginalPath
	}
	if err := checkRestoreDestination(dest); err != nil {
		return "", err
	}
	data, err := s.loadVerified(e)
	if err != nil {
		return "", err
	}
	abs, err := filepath.Abs(dest)
	if err != nil {
		return "", fmt.Errorf("quarantine: resolve restore destination: %w", err)
	}
	if handled, err := platformRestoreFile(abs, data, e.Mode, overwrite); handled {
		if err != nil {
			return "", fmt.Errorf("quarantine: write restored file: %w", err)
		}
		return dest, nil
	}
	if dir := filepath.Dir(abs); dir != "" {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return "", fmt.Errorf("quarantine: create dest dir: %w", err)
		}
	}
	if err := writeFileAtomic(abs, data, e.Mode, overwrite); err != nil {
		return "", fmt.Errorf("quarantine: write restored file: %w", err)
	}
	return dest, nil
}

// Verify recomputes the stored blob digest for entry id and confirms it
// matches the index. It detects at-rest corruption and tampering without
// restoring. A missing blob is reported as ErrIntegrity.
func (s *Store) Verify(id string) error {
	e, err := s.find(id)
	if err != nil {
		return err
	}
	_, err = s.loadVerified(e)
	return err
}

// VerifyAll verifies every entry and returns the IDs that failed, in index
// order. A nil error with an empty slice means the whole vault is intact.
func (s *Store) VerifyAll() (failed []string, err error) {
	idx, err := s.readIndex()
	if err != nil {
		return nil, err
	}
	for _, e := range idx.Entries {
		if _, err := s.loadVerified(e); err != nil {
			failed = append(failed, e.ID)
		}
	}
	return failed, nil
}

// List returns every entry, newest first.
func (s *Store) List() ([]Entry, error) {
	idx, err := s.readIndex()
	if err != nil {
		return nil, err
	}
	out := append([]Entry(nil), idx.Entries...)
	sort.SliceStable(out, func(i, j int) bool {
		return out[i].QuarantinedAt.After(out[j].QuarantinedAt)
	})
	return out, nil
}

// Get returns a single entry by ID.
func (s *Store) Get(id string) (Entry, error) { return s.find(id) }

// Delete permanently purges entry id: its blob and its index row. Use it to
// expire a vault entry the operator has decided on. Deleting a non-existent ID
// returns ErrNotFound.
func (s *Store) Delete(id string) error {
	return s.withLock(func() error {
		idx, err := s.readIndex()
		if err != nil {
			return err
		}
		kept := idx.Entries[:0:0]
		found := false
		for _, e := range idx.Entries {
			if e.ID == id {
				found = true
				continue
			}
			kept = append(kept, e)
		}
		if !found {
			return ErrNotFound
		}
		idx.Entries = kept
		if err := s.writeIndex(idx); err != nil {
			return err
		}
		if err := os.Remove(s.blobPath(id)); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("quarantine: removed entry %s from the index but could not remove its blob: %w", id, err)
		}
		return nil
	})
}

// ── internals ────────────────────────────────────────────────────────────────

// loadVerified reads the masked blob, checks both digests, and returns the
// original bytes. It is the one place the integrity contract is enforced, so
// Restore and Verify share exactly the same checks.
func (s *Store) loadVerified(e Entry) ([]byte, error) {
	if e.Size < 0 || e.Size > maxEntrySize {
		return nil, fmt.Errorf("%w: invalid blob size for %s", ErrIntegrity, e.ID)
	}
	masked, _, err := safefs.ReadFileNoFollow(s.blobPath(e.ID), e.Size)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("%w: blob for %s is missing", ErrIntegrity, e.ID)
		}
		if errors.Is(err, safefs.ErrTooLarge) || errors.Is(err, safefs.ErrNotRegular) {
			return nil, fmt.Errorf("%w: blob for %s is invalid: %w", ErrIntegrity, e.ID, err)
		}
		return nil, fmt.Errorf("quarantine: read blob: %w", err)
	}
	if int64(len(masked)) != e.Size {
		return nil, fmt.Errorf("%w: blob size for %s does not match the index", ErrIntegrity, e.ID)
	}
	if got := sha256.Sum256(masked); hex.EncodeToString(got[:]) != e.StoredSHA256 {
		return nil, fmt.Errorf("%w: stored blob for %s does not match recorded digest", ErrIntegrity, e.ID)
	}
	key, err := hex.DecodeString(e.Key)
	if err != nil || len(key) == 0 {
		return nil, fmt.Errorf("%w: mask key for %s is unusable", ErrIntegrity, e.ID)
	}
	xorMaskInPlace(masked, key)
	if got := sha256.Sum256(masked); hex.EncodeToString(got[:]) != e.SHA256 {
		return nil, fmt.Errorf("%w: unmasked bytes for %s do not reproduce the original digest", ErrIntegrity, e.ID)
	}
	return masked, nil
}

func (s *Store) find(id string) (Entry, error) {
	idx, err := s.readIndex()
	if err != nil {
		return Entry{}, err
	}
	for _, e := range idx.Entries {
		if e.ID == id {
			return e, nil
		}
	}
	return Entry{}, ErrNotFound
}

func (s *Store) appendEntry(e Entry) error {
	return s.withLock(func() error {
		idx, err := s.readIndex()
		if err != nil {
			return err
		}
		idx.Entries = append(idx.Entries, e)
		return s.writeIndex(idx)
	})
}

// maxIndexBytes bounds the vault index, generously: an entry is a few hundred
// bytes, so this is over half a million quarantined files.
const maxIndexBytes = 256 << 20

func (s *Store) readIndex() (*index, error) {
	data, _, err := safefs.ReadFileNoFollow(s.indexPath(), maxIndexBytes)
	if err != nil {
		return nil, fmt.Errorf("quarantine: read index: %w", err)
	}
	var idx index
	if err := json.Unmarshal(data, &idx); err != nil {
		return nil, fmt.Errorf("quarantine: parse index: %w", err)
	}
	if idx.Version != indexVersion {
		return nil, fmt.Errorf("quarantine: index version %d is not supported (want %d)", idx.Version, indexVersion)
	}
	for i, entry := range idx.Entries {
		var id [16]byte
		if len(entry.ID) != hex.EncodedLen(len(id)) {
			return nil, fmt.Errorf("%w: index entry %d has an invalid blob ID", ErrIntegrity, i+1)
		}
		if _, err := hex.Decode(id[:], []byte(entry.ID)); err != nil {
			return nil, fmt.Errorf("%w: index entry %d has an invalid blob ID", ErrIntegrity, i+1)
		}
	}
	return &idx, nil
}

func (s *Store) writeIndex(idx *index) error {
	idx.Version = indexVersion
	data, err := json.MarshalIndent(idx, "", "  ")
	if err != nil {
		return fmt.Errorf("quarantine: encode index: %w", err)
	}
	return writeFileAtomic(s.indexPath(), data, 0o600, true)
}

// writeFileAtomic publishes a complete file from a temp file on the same
// filesystem. Linking the temp name installs it only when path is still free.
func writeFileAtomic(path string, data []byte, mode os.FileMode, overwrite bool) error {
	if handled, err := platformWriteFileAtomic(path, data, mode, overwrite); handled {
		return err
	}
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	// fsync the data before the rename so a crash can never leave a renamed-in
	// file with unflushed (zero or torn) contents — the vault's integrity seal
	// is only meaningful if the bytes it covers actually reached disk.
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if overwrite {
		if err := os.Rename(tmpName, path); err != nil {
			return err
		}
	} else if err := os.Link(tmpName, path); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrExists
		}
		return err
	}
	// Best-effort fsync of the directory so the rename itself is durable.
	if d, derr := os.Open(dir); derr == nil {
		_ = d.Sync()
		_ = d.Close()
	}
	return nil
}

// xorMaskInPlace masks data in place with key repeated to length, avoiding a
// second full-file allocation during quarantine and restore.
func xorMaskInPlace(data, key []byte) {
	for i := range data {
		data[i] ^= key[i%len(key)]
	}
}

// xorMask returns data XOR-masked with key repeated to length. It is its own
// inverse, which is why one function serves both store and restore.
func xorMask(data, key []byte) []byte {
	out := make([]byte, len(data))
	copy(out, data)
	xorMaskInPlace(out, key)
	return out
}

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return nil, fmt.Errorf("quarantine: read randomness: %w", err)
	}
	return b, nil
}

func randomHex(n int) (string, error) {
	b, err := randomBytes(n)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}
