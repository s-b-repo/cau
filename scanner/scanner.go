package scanner

import (
	"bufio"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/s-b-repo/cau/internal/parallel"
	"github.com/s-b-repo/cau/internal/peeler"
	"github.com/s-b-repo/cau/internal/safefs"
	"github.com/s-b-repo/cau/scanner/archive"
	"github.com/s-b-repo/cau/scanner/chm"
	"github.com/s-b-repo/cau/scanner/encchain"
	"github.com/s-b-repo/cau/scanner/fusion"
	"github.com/s-b-repo/cau/scanner/iso"
	"github.com/s-b-repo/cau/scanner/linuxpkg"
	"github.com/s-b-repo/cau/scanner/lnk"
	"github.com/s-b-repo/cau/scanner/ole"
	"github.com/s-b-repo/cau/scanner/pdf"
	"github.com/s-b-repo/cau/scanner/static"
	"github.com/s-b-repo/cau/scanner/stego"
	"github.com/s-b-repo/cau/scanner/tradecraft"
)

// Verdict represents the outcome of a file scan.
type Verdict string

const (
	VerdictMalicious Verdict = "MALICIOUS"
	VerdictClean     Verdict = "CLEAN"
	VerdictError     Verdict = "ERROR"
)

// ScanResult holds the full result of scanning a single file with the hash
// and YARA detectors. Heuristics are reported separately (HeuristicResult)
// because they produce a score, not a verdict.
type ScanResult struct {
	FilePath string
	// Size is the file size in bytes. 0 when the file could not be stat-ed.
	Size   int64
	MD5    string
	SHA1   string
	SHA256 string

	// Hash detection fields
	Detected   bool
	MatchType  string // e.g. "SHA256", "MD5", "SHA1"
	MatchHash  string // the specific hash that matched
	ThreatName string

	// YARA detection fields
	YaraMatches []YaraMatch

	// Warnings records non-fatal problems (a YARA scan that timed out after
	// collecting some matches, for example). They never change the verdict.
	Warnings []string
	// Panics lists detectors that panicked on this file. Each also has a warning,
	// so reports show it; this is the form a caller can act on.
	Panics []DetectorPanic

	// Static is the structural analysis (entropy, fuzzy hashes, PE anatomy,
	// anomalies), nil when the engine ran without it. Like heuristics it
	// produces a score against a threshold, not a verdict: a breach is the
	// SUSPICIOUS tier, never MALICIOUS.
	Static *static.Result

	// Stego is the invisible-codepoint analysis of text and code artifacts
	// (zero-width steganography, Trojan Source bidi controls), nil when the
	// engine ran without it. A breach is the SUSPICIOUS tier.
	Stego *stego.Result

	// EncChain is the encoded-executable analysis (base64/hex layers that
	// decode to a PE/ELF header). nil when the detector did not run.
	EncChain *encchain.Result

	// LNK is the Windows Shell Link (.lnk) analysis (malicious-shortcut
	// delivery: interpreter arguments, obfuscation, lures). nil when the
	// detector did not run. A breach is the SUSPICIOUS tier.
	LNK *lnk.Result

	// OLE is the OLE compound-file analysis (VBA macro tradecraft: auto-exec
	// entry points, suspicious calls, embedded-object lures). nil when the
	// detector did not run. A breach is the SUSPICIOUS tier.
	OLE *ole.Result

	// PDF is the PDF malicious-document analysis (auto-run actions, embedded
	// JavaScript, Launch, embedded files, name obfuscation). nil when the
	// detector did not run. A breach is the SUSPICIOUS tier.
	PDF *pdf.Result

	// ISO is the ISO 9660 malicious-container analysis (the .lnk+hidden-payload
	// email-smuggling shape, autorun.inf). nil when the detector did not run.
	// A breach is the SUSPICIOUS tier.
	ISO *iso.Result

	// LinuxPkg is the Linux software-package analysis (.deb/.rpm/Arch/Flatpak/
	// AppImage/PKGBUILD install-time scripts that run as root: remote-download-
	// into-shell, reverse shells, persistence, privilege escalation). nil when
	// the detector did not run. A breach is the SUSPICIOUS tier.
	LinuxPkg *linuxpkg.Result

	// Peel is the obfuscation-chain analysis (NOVEL-012): a bounded tree unwrap
	// of nested encoding/compression layers where chain depth is the signal.
	// nil when the detector did not run. A breach is the SUSPICIOUS tier.
	Peel *peeler.Result

	// Archive is the compressed-container analysis (ZIP/TAR/gzip): bombs,
	// Zip-Slip, lure and payload members. nil when the detector did not run. A
	// breach is the SUSPICIOUS tier.
	Archive *archive.Result

	// CHM is the Compiled HTML Help analysis (embedded executables, shortcuts,
	// dangerous scripts). nil when the detector did not run. A breach is the
	// SUSPICIOUS tier.
	CHM *chm.Result

	// Tradecraft is the behavioural analysis of scripts and payload bytes (web
	// shells, network shells, in-memory loaders, shellcode, in the clear or in
	// a decoded carrier). nil when the detector did not run. A breach is the
	// SUSPICIOUS tier.
	Tradecraft *tradecraft.Result

	// Fusion is the lattice's view over every detector that ran: which
	// sources agreed, how strongly, and what techniques the agreeing evidence
	// carries. nil when no detector was configured. It can be SUSPICIOUS when
	// no single detector crossed its own threshold (Fusion.Corroborated).
	Fusion *fusion.Verdict

	Verdict  Verdict
	ScanTime time.Duration
	Error    error
}

// ── Signature database ───────────────────────────────────────────────────────

// Signature represents a single entry in the hash database.
type Signature struct {
	HashType   string // "MD5", "SHA1", "SHA256"
	Hash       string // lowercase hex
	ThreatName string
	// Line is the 1-based line in the source file the entry came from
	// (0 for entries added programmatically).
	Line int
}

// hashLengths maps every supported hash type to the exact hex length it must
// have. A hash of the wrong length can never match anything, so storing it only
// inflates the signature count while detecting nothing.
var hashLengths = map[string]int{
	"MD5":    32,
	"SHA1":   40,
	"SHA256": 64,
}

// HashTypes returns the supported hash types in canonical order.
func HashTypes() []string { return []string{"MD5", "SHA1", "SHA256"} }

// NormalizeHashType canonicalises the spellings people actually type
// ("sha-256", "Sha1", "md5") onto the canonical "MD5" / "SHA1" / "SHA256".
func NormalizeHashType(t string) (string, error) {
	n := strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(t), "-", ""))
	if _, ok := hashLengths[n]; !ok {
		return "", fmt.Errorf("unsupported hash type %q (want MD5, SHA1 or SHA256)", t)
	}
	return n, nil
}

// HashTypeFor infers the hash type from the length of a hex digest.
func HashTypeFor(hash string) (string, bool) {
	for _, t := range HashTypes() {
		if hashLengths[t] == len(strings.TrimSpace(hash)) {
			return t, true
		}
	}
	return "", false
}

// ValidateHash checks a (type, digest) pair and returns the canonical form. It
// rejects non-hex digests, digests of the wrong length for the declared type
// (naming the type the length *does* fit, which is the usual copy-paste
// mistake), and unknown types.
func ValidateHash(hashType, digest string) (normType, normHash string, err error) {
	normType, err = NormalizeHashType(hashType)
	if err != nil {
		return "", "", err
	}
	normHash = strings.ToLower(strings.TrimSpace(digest))
	if normHash == "" {
		return "", "", fmt.Errorf("empty %s hash", normType)
	}
	for i := 0; i < len(normHash); i++ {
		c := normHash[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", "", fmt.Errorf("%s hash %q is not hexadecimal (offending character %q at position %d)",
				normType, normHash, c, i+1)
		}
	}
	if want := hashLengths[normType]; len(normHash) != want {
		if fits, ok := HashTypeFor(normHash); ok {
			return "", "", fmt.Errorf("%s hash %q has %d hex characters, want %d (the length matches %s)",
				normType, normHash, len(normHash), want, fits)
		}
		return "", "", fmt.Errorf("%s hash %q has %d hex characters, want %d",
			normType, normHash, len(normHash), want)
	}
	return normType, normHash, nil
}

// sigEntry is the compact, pointer-free value stored in the per-algorithm hash
// maps. Storing raw byte arrays as keys and interned uint32 name indices keeps
// memory overhead low and eliminates GC pointer scanning across hundreds of
// thousands of threat-intelligence hashes.
type sigEntry struct {
	nameIdx uint32
	line    uint32
}

// SignatureDB holds all loaded signatures, indexed by raw binary digest per
// algorithm for fast, low-memory lookup.
//
// Every entry has been validated (known type, hex, exact length) and is unique:
// a duplicate hash is reported as a warning instead of silently overwriting the
// earlier entry, so Count() is the number of hashes that can actually match.
type SignatureDB struct {
	md5Map    map[[md5.Size]byte]sigEntry
	sha1Map   map[[sha1.Size]byte]sigEntry
	sha256Map map[[sha256.Size]byte]sigEntry
	names     []string
	nameToIdx map[string]uint32
	warnings  []string
	source    string
	skipped   int
}

// NewSignatureDB returns an empty database.
func NewSignatureDB() *SignatureDB {
	return &SignatureDB{
		md5Map:    make(map[[md5.Size]byte]sigEntry),
		sha1Map:   make(map[[sha1.Size]byte]sigEntry),
		sha256Map: make(map[[sha256.Size]byte]sigEntry),
		nameToIdx: make(map[string]uint32),
	}
}

func isSignatureFile(name string) bool {
	switch strings.ToLower(filepath.Ext(name)) {
	case ".txt", ".hdb", ".hsb", ".sha256", ".sha1", ".md5":
		return true
	}
	return false
}

// LoadSignatures reads either a single signature file or a directory of
// signature files (.txt, .hdb, .hsb, .sha256, .sha1, .md5) into a SignatureDB.
// Lines starting with '#' or that are blank are skipped.
// Supported line formats:
//   - CAU pipe-delimited: HASH_TYPE|HASH|THREAT_NAME
//   - ClamAV .hdb/.hsb:   HEXHASH:SIZE:THREAT_NAME[:MINFLEVEL]
//
// Malformed, invalid and duplicate lines are skipped and recorded in
// Warnings(); they are not fatal because one bad line must not disable hash
// detection entirely. An unreadable file is fatal.
func LoadSignatures(path string) (*SignatureDB, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("could not open signature database: %w", err)
	}
	if !info.IsDir() {
		f, _, err := safefs.Open(path)
		if err != nil {
			return nil, fmt.Errorf("could not open signature database: %w", err)
		}
		defer f.Close()
		return ParseSignatures(f, path)
	}

	walkRoot := safefs.WalkRoot(path)
	var files []string
	err = filepath.WalkDir(walkRoot, func(p string, d fs.DirEntry, werr error) error { // audit:ok walkRoot is resolved with safefs.WalkRoot above
		if werr != nil {
			return werr
		}
		if d.IsDir() {
			if p != walkRoot && p != path && strings.HasPrefix(d.Name(), ".") {
				return filepath.SkipDir
			}
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if isSignatureFile(d.Name()) {
			files = append(files, p)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("could not walk signature directory: %w", err)
	}
	sort.Strings(files)

	db := NewSignatureDB()
	for _, fp := range files {
		f, _, oerr := safefs.Open(fp)
		if oerr != nil {
			return nil, fmt.Errorf("could not open signature file %s: %w", fp, oerr)
		}
		perr := db.parseReader(f, fp)
		f.Close()
		if perr != nil {
			return nil, perr
		}
	}
	db.source = path
	return db, nil
}

// ParseSignatures is LoadSignatures over an io.Reader. source labels warnings.
func ParseSignatures(r io.Reader, source string) (*SignatureDB, error) {
	db := NewSignatureDB()
	if err := db.parseReader(r, source); err != nil {
		return nil, err
	}
	return db, nil
}

// parseClamAVLine recognises ClamAV .hdb/.hsb entries:
// hexhash:size:ThreatName[:minflevel]
func parseClamAVLine(line string, lineNum int) (Signature, bool) {
	parts := strings.Split(line, ":")
	if len(parts) < 3 {
		return Signature{}, false
	}
	rawHash := strings.TrimSpace(parts[0])
	hashType, ok := HashTypeFor(rawHash)
	if !ok {
		return Signature{}, false
	}
	sizeField := strings.TrimSpace(parts[1])
	if sizeField != "*" {
		if sizeField == "" {
			return Signature{}, false
		}
		for i := 0; i < len(sizeField); i++ {
			if sizeField[i] < '0' || sizeField[i] > '9' {
				return Signature{}, false
			}
		}
	}
	name := strings.TrimSpace(parts[2])
	return Signature{
		HashType:   hashType,
		Hash:       rawHash,
		ThreatName: name,
		Line:       lineNum,
	}, true
}

func (db *SignatureDB) parseReader(r io.Reader, source string) error {
	db.source = source

	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	lineNum := 0

	for sc.Scan() {
		lineNum++
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		var sig Signature
		if strings.ContainsRune(line, '|') {
			parts := strings.SplitN(line, "|", 3)
			if len(parts) != 3 {
				db.skip(lineNum, "malformed line (want HASH_TYPE|HASH|THREAT_NAME)")
				continue
			}
			sig = Signature{
				HashType:   parts[0],
				Hash:       parts[1],
				ThreatName: strings.TrimSpace(parts[2]),
				Line:       lineNum,
			}
		} else if clamSig, ok := parseClamAVLine(line, lineNum); ok {
			sig = clamSig
		} else {
			db.skip(lineNum, "malformed line (want HASH_TYPE|HASH|THREAT_NAME)")
			continue
		}

		if err := db.Add(sig); err != nil {
			db.skip(lineNum, err.Error())
		}
	}

	if err := sc.Err(); err != nil {
		return fmt.Errorf("error reading signature database: %w", err)
	}
	return nil
}

func (db *SignatureDB) skip(line int, why string) {
	db.skipped++
	db.warnings = append(db.warnings, fmt.Sprintf("%s:%d: skipped: %s", db.label(), line, why))
}

func (db *SignatureDB) label() string {
	if db.source == "" {
		return "<signatures>"
	}
	return db.source
}

func (db *SignatureDB) internName(name string) uint32 {
	if db.nameToIdx == nil {
		db.nameToIdx = make(map[string]uint32)
	}
	if idx, ok := db.nameToIdx[name]; ok {
		return idx
	}
	idx := uint32(len(db.names))
	db.names = append(db.names, name)
	db.nameToIdx[name] = idx
	return idx
}

func (db *SignatureDB) entryToSig(hashType, hexHash string, e sigEntry) Signature {
	var name string
	if uint64(e.nameIdx) < uint64(len(db.names)) {
		name = db.names[e.nameIdx]
	}
	return Signature{
		HashType:   hashType,
		Hash:       hexHash,
		ThreatName: name,
		Line:       int(e.line),
	}
}

func duplicateErr(t, h string, prev Signature, name string) error {
	if prev.ThreatName == name {
		return fmt.Errorf("duplicate %s %s (already listed as %q at line %d)", t, h, prev.ThreatName, prev.Line)
	}
	return fmt.Errorf("conflicting %s %s: already listed as %q at line %d, keeping the first entry",
		t, h, prev.ThreatName, prev.Line)
}

// Add validates sig and inserts it. It returns an error for an invalid hash,
// an empty or pipe-containing threat name, and for a hash that is already in
// the database (the error says which threat name the existing entry carries,
// so a conflicting re-labelling is visible rather than silently applied).
func (db *SignatureDB) Add(sig Signature) error {
	t, h, err := ValidateHash(sig.HashType, sig.Hash)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(sig.ThreatName)
	switch {
	case name == "":
		return fmt.Errorf("empty threat name for %s %s", t, h)
	case strings.ContainsAny(name, "|\r\n"):
		return fmt.Errorf("threat name %q must not contain '|' or line breaks", name)
	}

	line := uint32(0)
	if sig.Line > 0 {
		line = uint32(sig.Line)
	}

	switch t {
	case "MD5":
		var key [md5.Size]byte
		if _, err := hex.Decode(key[:], []byte(h)); err != nil {
			return err
		}
		if db.md5Map == nil {
			db.md5Map = make(map[[md5.Size]byte]sigEntry)
		}
		if prev, dup := db.md5Map[key]; dup {
			return duplicateErr(t, h, db.entryToSig(t, h, prev), name)
		}
		db.md5Map[key] = sigEntry{nameIdx: db.internName(name), line: line}
	case "SHA1":
		var key [sha1.Size]byte
		if _, err := hex.Decode(key[:], []byte(h)); err != nil {
			return err
		}
		if db.sha1Map == nil {
			db.sha1Map = make(map[[sha1.Size]byte]sigEntry)
		}
		if prev, dup := db.sha1Map[key]; dup {
			return duplicateErr(t, h, db.entryToSig(t, h, prev), name)
		}
		db.sha1Map[key] = sigEntry{nameIdx: db.internName(name), line: line}
	case "SHA256":
		var key [sha256.Size]byte
		if _, err := hex.Decode(key[:], []byte(h)); err != nil {
			return err
		}
		if db.sha256Map == nil {
			db.sha256Map = make(map[[sha256.Size]byte]sigEntry)
		}
		if prev, dup := db.sha256Map[key]; dup {
			return duplicateErr(t, h, db.entryToSig(t, h, prev), name)
		}
		db.sha256Map[key] = sigEntry{nameIdx: db.internName(name), line: line}
	}
	return nil
}

// Lookup checks whether a given hash (any type) is in the database.
func (db *SignatureDB) Lookup(hashValue string) (Signature, bool) {
	if db == nil {
		return Signature{}, false
	}
	h := strings.ToLower(strings.TrimSpace(hashValue))
	switch len(h) {
	case md5.Size * 2:
		if len(db.md5Map) == 0 {
			return Signature{}, false
		}
		var key [md5.Size]byte
		if _, err := hex.Decode(key[:], []byte(h)); err != nil {
			return Signature{}, false
		}
		if e, ok := db.md5Map[key]; ok {
			return db.entryToSig("MD5", h, e), true
		}
	case sha1.Size * 2:
		if len(db.sha1Map) == 0 {
			return Signature{}, false
		}
		var key [sha1.Size]byte
		if _, err := hex.Decode(key[:], []byte(h)); err != nil {
			return Signature{}, false
		}
		if e, ok := db.sha1Map[key]; ok {
			return db.entryToSig("SHA1", h, e), true
		}
	case sha256.Size * 2:
		if len(db.sha256Map) == 0 {
			return Signature{}, false
		}
		var key [sha256.Size]byte
		if _, err := hex.Decode(key[:], []byte(h)); err != nil {
			return Signature{}, false
		}
		if e, ok := db.sha256Map[key]; ok {
			return db.entryToSig("SHA256", h, e), true
		}
	}
	return Signature{}, false
}

// lookupDigests checks the binary keys in order of signature strength.
func (db *SignatureDB) lookupDigests(d digests) (Signature, bool) {
	if db == nil {
		return Signature{}, false
	}
	if e, ok := db.sha256Map[d.sha256Raw]; ok {
		return db.entryToSig("SHA256", d.sha256, e), true
	}
	if e, ok := db.sha1Map[d.sha1Raw]; ok {
		return db.entryToSig("SHA1", d.sha1, e), true
	}
	if e, ok := db.md5Map[d.md5Raw]; ok {
		return db.entryToSig("MD5", d.md5, e), true
	}
	return Signature{}, false
}

// Count returns the number of unique, valid signatures loaded.
func (db *SignatureDB) Count() int {
	if db == nil {
		return 0
	}
	return len(db.md5Map) + len(db.sha1Map) + len(db.sha256Map)
}

// CountByType returns the number of signatures per hash type.
func (db *SignatureDB) CountByType() map[string]int {
	out := make(map[string]int, 3)
	if db == nil {
		return out
	}
	if n := len(db.md5Map); n > 0 {
		out["MD5"] = n
	}
	if n := len(db.sha1Map); n > 0 {
		out["SHA1"] = n
	}
	if n := len(db.sha256Map); n > 0 {
		out["SHA256"] = n
	}
	return out
}

// Skipped returns how many lines were rejected while loading.
func (db *SignatureDB) Skipped() int { return db.skipped }

// Warnings returns one message per rejected line, in file order.
func (db *SignatureDB) Warnings() []string {
	return append([]string(nil), db.warnings...)
}

// Source returns the path the database was loaded from, if any.
func (db *SignatureDB) Source() string { return db.source }

// Signatures returns every entry sorted by hash type, then hash.
func (db *SignatureDB) Signatures() []Signature {
	if db == nil {
		return nil
	}
	out := make([]Signature, 0, db.Count())
	for k, e := range db.md5Map {
		out = append(out, db.entryToSig("MD5", hex.EncodeToString(k[:]), e))
	}
	for k, e := range db.sha1Map {
		out = append(out, db.entryToSig("SHA1", hex.EncodeToString(k[:]), e))
	}
	for k, e := range db.sha256Map {
		out = append(out, db.entryToSig("SHA256", hex.EncodeToString(k[:]), e))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].HashType != out[j].HashType {
			return out[i].HashType < out[j].HashType
		}
		return out[i].Hash < out[j].Hash
	})
	return out
}

// AddSignature validates a new signature against the existing database file
// and appends it. It refuses duplicates and conflicting re-labellings instead of
// appending a line that LoadSignatures would then reject anyway.
func AddSignature(dbPath, hashType, hashValue, threatName string) error {
	t, h, err := ValidateHash(hashType, hashValue)
	if err != nil {
		return err
	}
	name := strings.TrimSpace(threatName)
	if name == "" {
		return fmt.Errorf("threat name must not be empty")
	}
	if strings.ContainsAny(name, "|\r\n") {
		return fmt.Errorf("threat name %q must not contain '|' or line breaks", name)
	}

	existing, err := LoadSignatures(dbPath)
	switch {
	case err == nil:
		if prev, dup := existing.Lookup(h); dup {
			if prev.ThreatName == name {
				return fmt.Errorf("%s %s is already in %s (line %d)", t, h, dbPath, prev.Line)
			}
			return fmt.Errorf("%s %s is already in %s as %q (line %d); remove that line first to re-label it",
				t, h, dbPath, prev.ThreatName, prev.Line)
		}
	case errors.Is(err, fs.ErrNotExist):
		// A brand new database: nothing to collide with.
	default:
		return err
	}

	f, err := safefs.OpenFileNoFollow(dbPath, os.O_APPEND|os.O_RDWR|os.O_CREATE, 0o644) // audit:ok safefs.OpenFileNoFollow enforces O_NOFOLLOW + Lstat symlink refusal
	if err != nil {
		return fmt.Errorf("could not open signature database for writing: %w", err)
	}

	// Make sure the new entry starts on its own line even if the file does not
	// end with a newline.
	prefix := ""
	if fi, serr := f.Stat(); serr == nil && fi.Size() > 0 {
		buf := make([]byte, 1)
		if _, rerr := f.ReadAt(buf, fi.Size()-1); rerr == nil && buf[0] != '\n' {
			prefix = "\n"
		}
	}

	if _, err = fmt.Fprintf(f, "%s%s|%s|%s\n", prefix, t, h, name); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

// ── Hashing ──────────────────────────────────────────────────────────────────

type digests struct {
	md5, sha1, sha256 string
	md5Raw            [md5.Size]byte
	sha1Raw           [sha1.Size]byte
	sha256Raw         [sha256.Size]byte
}

// hashFile computes MD5, SHA-1, and SHA-256 of a file in a single streaming pass.
func hashFile(path string) (digests, error) {
	f, _, err := safefs.Open(path)
	if err != nil {
		return digests{}, fmt.Errorf("could not open file: %w", err)
	}
	defer f.Close()
	return hashReader(f)
}

// hashReader computes the three digests in one streaming pass. The reader
// goroutine hashes MD5 itself and hands SHA-1 and SHA-256 to a helper that
// lives for the whole pass: a parallel.Do per chunk would start and join three
// goroutines for every 1 MiB, which on a multi-gigabyte file is thousands of
// short-lived batches that cost more than the hashing they save. Two buffers
// cycle between reader and helper, so a chunk is never overwritten before both
// sides have hashed it. Before the digests are read the reader closes the
// ready channel and waits for the helper to finish: the last chunk handed
// over must be hashed by SHA-1 and SHA-256 too, not only by MD5.
func hashReader(r io.Reader) (digests, error) {
	return hashReaderMode(r, false)
}

func hashReaderMode(r io.Reader, serial bool) (digests, error) {
	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()
	if serial {
		if _, err := io.Copy(io.MultiWriter(hMD5, hSHA1, hSHA256), r); err != nil {
			return digests{}, fmt.Errorf("could not hash file: %w", err)
		}
	} else if err := hashPipeline(r, hMD5, hSHA1, hSHA256); err != nil {
		return digests{}, err
	}
	var m [md5.Size]byte
	var s1 [sha1.Size]byte
	var s2 [sha256.Size]byte
	hMD5.Sum(m[:0])
	hSHA1.Sum(s1[:0])
	hSHA256.Sum(s2[:0])
	return makeDigests(m, s1, s2), nil
}

func hashPipeline(r io.Reader, hMD5, hSHA1, hSHA256 hash.Hash) error {
	ready := make(chan []byte, 1)
	back := make(chan []byte, 2)
	back <- make([]byte, 1<<20)
	back <- make([]byte, 1<<20)
	broke := make(chan any, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		for chunk := range ready {
			if p := func() (p any) {
				defer func() { p = recover() }()
				_, _ = hSHA1.Write(chunk)
				_, _ = hSHA256.Write(chunk)
				return nil
			}(); p != nil {
				// Carried back the way parallel.Do carries one, and the buffer
				// is recycled anyway: a helper that died quietly would leave
				// the reader waiting for this buffer for ever.
				broke <- p
				back <- chunk[:cap(chunk)]
				return
			}
			back <- chunk[:cap(chunk)]
		}
	}()
	defer func() {
		close(ready)
		<-done
		// A failure on the last chunk can land after the reader saw EOF.
		select {
		case p := <-broke:
			panic(p) // audit:ok carry the helper panic back to the scanning goroutine
		default:
		}
	}()

	buf := <-back
	for {
		n, err := r.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			ready <- chunk
			_, _ = hMD5.Write(chunk)
			buf = <-back
		}
		select {
		case p := <-broke:
			panic(p) // audit:ok the worker's panic is re-raised here on purpose; the caller's recover turns it into a per-file error
		default:
		}
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("could not hash file: %w", err)
		}
	}
	return nil
}

// hashBytes computes the three digests of an in-memory buffer.
func hashBytes(data []byte) digests {
	return hashBytesMode(data, false)
}

func hashBytesMode(data []byte, serial bool) digests {
	if serial || len(data) < hashInParallelFrom {
		return makeDigests(md5.Sum(data), sha1.Sum(data), sha256.Sum256(data))
	}
	var m [md5.Size]byte
	var s1 [sha1.Size]byte
	var s2 [sha256.Size]byte
	parallel.Share(3, func(i int) {
		switch i {
		case 0:
			m = md5.Sum(data)
		case 1:
			s1 = sha1.Sum(data)
		case 2:
			s2 = sha256.Sum256(data)
		}
	})
	return makeDigests(m, s1, s2)
}

func makeDigests(m [md5.Size]byte, s1 [sha1.Size]byte, s2 [sha256.Size]byte) digests {
	return digests{
		md5:       hex.EncodeToString(m[:]),
		sha1:      hex.EncodeToString(s1[:]),
		sha256:    hex.EncodeToString(s2[:]),
		md5Raw:    m,
		sha1Raw:   s1,
		sha256Raw: s2,
	}
}

// hashInParallelFrom is where three goroutines start to beat three function calls.
// Nearly every file a scan meets is below it.
const hashInParallelFrom = 256 << 10

// ── Compatibility entry points ───────────────────────────────────────────────

// ScanFile scans a single file against the hash signature database and,
// optionally, a compiled YARA ruleset. Pass nil for ys to skip YARA scanning.
// It is a thin wrapper over Engine for callers that do not need heuristics.
func ScanFile(path string, db *SignatureDB, ys *YaraScanner) ScanResult {
	res, _ := (&Engine{DB: db, Yara: ys}).ScanFile(path)
	return res
}

// ScanDirectory recursively scans all regular files in a directory, in walk
// order, using a single worker. See Engine.ScanDirectory for concurrency.
func ScanDirectory(root string, db *SignatureDB, ys *YaraScanner) []ScanResult {
	results, _ := (&Engine{DB: db, Yara: ys, Jobs: 1}).ScanDirectory(root, nil)
	return results
}
