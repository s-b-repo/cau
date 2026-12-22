// Package archive analyses a compressed container — ZIP, TAR, gzip and their
// tar.gz nesting — as the subject of inspection in its own right. It asks
// container-hygiene questions (is this a decompression bomb, does a member
// escape the extraction root, is the single member a disguised executable, is
// the payload locked away behind encryption) rather than package-identity
// questions, which the linuxpkg detector owns. It never writes to disk, never
// executes a member, and bounds every read so a hostile archive cannot make it
// allocate or decompress without limit.
//
// One zip shape is looked into further: an Office Open XML document
// (.docm/.xlsm/.pptm and their macro-free siblings), whose embedded VBA
// project and attached-template relationship are inspected in ooxml.go.
package archive

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"path"
	"sort"
	"strings"

	"github.com/s-b-repo/cau/internal/safefs"
	"github.com/s-b-repo/cau/scanner/ole"
)

// Parsing and safety limits.
const (
	// DefaultMaxSize is the largest archive read into memory.
	DefaultMaxSize int64 = 256 << 20
	// maxMembers bounds the entry count walked; a benign source tree is well
	// under this, and a central directory claiming more is itself suspicious.
	maxMembers = 100000
	// maxDecompress caps the bytes any single stream is decompressed to when
	// content must be inspected (gzip body, member magic), so a bomb cannot
	// expand without limit.
	maxDecompress = 64 << 20
	// maxMagicPeek is how many bytes of a member are decompressed to read its
	// magic; a few hundred is plenty and keeps streaming-deflate bombs bounded.
	maxMagicPeek = 512
	// maxMembersPeeked bounds how many members are opened for magic.
	maxMembersPeeked = 512
)

// Bomb thresholds. A ratio alone is not a bomb (a mostly-zero disk image
// compresses enormously and benignly), so the ratio must come with real
// absolute size, or the absolute size must be large on its own.
const (
	bombRatio    = 100
	bombRatioAbs = 50 << 20
	bombAbsolute = 1 << 30
)

// Scoring. The scale mirrors the sibling lnk/pdf/iso detectors
// (DefaultThreshold 8).
const (
	scoreBomb          = 7
	scorePathTraversal = 6
	scoreLureDoubleExt = 6
	scoreSingleExec    = 5
	scoreEncrypted     = 3
	scoreScriptMember  = 3
	scoreSizeMismatch  = 3
	scoreExecMember    = 2
	scoreNested        = 2
)

// maxActualCountBytes bounds the total inflated bytes streamed to cross-check
// declared member sizes against reality (see analyzeZip). Past it, remaining
// members are scored on their declared sizes and the summary says so.
const maxActualCountBytes = 256 << 20

// ATT&CK techniques this detector maps to.
const (
	techMasquerade = "T1036"     // double-extension lure
	techUserExec   = "T1204.002" // a lone malicious file delivered in a container
	techObfuscated = "T1027"     // encrypted member, nesting to evade inspection
)

// DefaultThreshold is the shipped score at which a container is reported
// suspicious.
const DefaultThreshold = 8

// Threshold is used when a caller passes none. A variable so operators can
// retune it without a rebuild.
var Threshold = DefaultThreshold

// Options tunes an analysis.
type Options struct {
	Threshold int
	MaxSize   int64
	// OLEThreshold is handed to the OLE pass run over an OOXML document's
	// embedded vbaProject.bin (0 = the ole package default). It sets
	// EmbeddedVBA.Threshold only; the container's own verdict uses Threshold.
	OLEThreshold int
}

func (o Options) threshold() int {
	if o.Threshold > 0 {
		return o.Threshold
	}
	return Threshold
}

// Finding is one labeled container observation.
type Finding struct {
	Class     string `json:"class"`
	Score     int    `json:"score"`
	Technique string `json:"technique,omitempty"`
	Detail    string `json:"detail"`
	// Evidence names the triggering member; it never carries member content.
	// For a finding carried out of an embedded VBA project it is the OLE
	// pass's evidence (a matched needle or stream name); for the remote
	// template it is the target host.
	Evidence string `json:"evidence,omitempty"`
	// Via names the member the finding was read out of, for findings that
	// came from inspecting one member's content (an OOXML vbaProject.bin or
	// relationship part). Empty for container-level findings.
	Via string `json:"via,omitempty"`
}

// Summary is the enumerated shape of the container, for the report.
type Summary struct {
	// Format is "zip", "tar", "gzip" or "tar.gz"; a zip recognised as an
	// Office Open XML document reads "ooxml-word", "ooxml-excel" or
	// "ooxml-powerpoint" instead.
	Format       string `json:"format"`
	Members      int    `json:"members"`
	Compressed   int64  `json:"compressed_bytes"`
	Uncompressed int64  `json:"uncompressed_bytes"`
	Encrypted    int    `json:"encrypted_members,omitempty"`
	Executables  int    `json:"executable_members,omitempty"`
	NotInspected string `json:"not_inspected,omitempty"`
	// VBAMember names the vbaProject.bin member the OLE pass was run over.
	VBAMember string `json:"vba_member,omitempty"`
}

// Result is the analysis of one container.
type Result struct {
	FilePath  string    `json:"path,omitempty"`
	Size      int       `json:"size"`
	Findings  []Finding `json:"findings,omitempty"`
	Score     int       `json:"score"`
	Threshold int       `json:"threshold"`
	Parsed    *Summary  `json:"parsed,omitempty"`
	Skipped   string    `json:"skipped,omitempty"`
	Error     error     `json:"-"`
	// EmbeddedVBA is the OLE pass's full result for an OOXML document's
	// vbaProject.bin member (has_vba, modules, the per-module source-state
	// table, its own score and threshold). Its findings are also carried into
	// Findings under the archive.ooxml.* classes and counted in Score, so it
	// is detail, not a second verdict. Nil when no VBA project was inspected.
	EmbeddedVBA *ole.Result `json:"embedded_vba,omitempty"`
}

// EffectiveThreshold returns the threshold applied to this result.
func (r *Result) EffectiveThreshold() int {
	if r == nil {
		return Threshold
	}
	if r.Threshold > 0 {
		return r.Threshold
	}
	return Threshold
}

// Detected reports whether the score reached the threshold.
func (r *Result) Detected() bool {
	return r != nil && r.Error == nil && r.Skipped == "" && r.Score >= r.EffectiveThreshold()
}

// HasObservation reports whether any finding fired below the threshold.
func (r *Result) HasObservation() bool {
	return r != nil && len(r.Findings) > 0
}

// IsArchive reports whether the buffer begins like a supported container.
func IsArchive(data []byte) bool {
	return isZip(data) || isGzip(data) || isTar(data)
}

func isZip(data []byte) bool {
	return len(data) >= 4 && data[0] == 'P' && data[1] == 'K' &&
		(data[2] == 3 && data[3] == 4 || data[2] == 5 && data[3] == 6 || data[2] == 7 && data[3] == 8)
}

func isGzip(data []byte) bool {
	return len(data) >= 3 && data[0] == 0x1f && data[1] == 0x8b && data[2] == 8
}

func isTar(data []byte) bool {
	// "ustar" lives at offset 257; also accept the older magic variants.
	if len(data) < 262 {
		return false
	}
	m := data[257:262]
	return string(m) == "ustar" || (m[0] == 'u' && m[1] == 's' && m[2] == 't' && m[3] == 'a' && m[4] == 'r')
}

// Analyze inspects data and returns a non-nil Result. A buffer that is not a
// supported container gets an immediate zero-score result.
func Analyze(data []byte, opts Options) *Result {
	r := &Result{Size: len(data), Threshold: opts.threshold()}
	switch {
	case isZip(data):
		r.analyzeZip(data, opts)
	case isGzip(data):
		r.analyzeGzip(data)
	case isTar(data):
		r.analyzeTar(data)
	default:
		return r
	}
	sort.SliceStable(r.Findings, func(i, j int) bool { return r.Findings[i].Class < r.Findings[j].Class })
	for _, f := range r.Findings {
		r.Score += f.Score
	}
	return r
}

// ScanFile reads a file (subject to the size cap) and analyses it.
func ScanFile(path string, opts Options) *Result {
	max := opts.MaxSize
	if max <= 0 {
		max = DefaultMaxSize
	}
	fi, err := os.Stat(path)
	if err != nil {
		return &Result{FilePath: path, Threshold: opts.threshold(), Skipped: "stat: " + err.Error()}
	}
	if fi.Size() > max {
		return &Result{FilePath: path, Threshold: opts.threshold(), Size: clampIntSize(fi.Size()),
			Skipped: fmt.Sprintf("file is %d bytes, over the %d byte in-memory limit", fi.Size(), max)}
	}
	data, err := safefs.ReadFile(path, max)
	if err != nil {
		return &Result{FilePath: path, Threshold: opts.threshold(), Skipped: "read: " + err.Error()}
	}
	r := Analyze(data, opts)
	r.FilePath = path
	return r
}

// ── member classification ────────────────────────────────────────────────────

type memberKind int

const (
	kindOther memberKind = iota
	kindExecutable
	kindScript
)

// executable and script extensions that make a member a payload rather than
// data. Names are compared lower-cased.
var execExts = map[string]bool{
	".exe": true, ".scr": true, ".com": true, ".pif": true, ".cpl": true,
	".dll": true, ".jar": true, ".msi": true, ".msix": true, ".appx": true,
}
var scriptExts = map[string]bool{
	".js": true, ".jse": true, ".vbs": true, ".vbe": true, ".wsf": true, ".wsh": true,
	".hta": true, ".ps1": true, ".bat": true, ".cmd": true, ".lnk": true, ".scf": true,
	".reg": true, ".jnlp": true,
}

// lureFirstExts are the benign-looking extensions a double-extension lure wears
// before the real executable one (report.pdf.exe).
var lureFirstExts = map[string]bool{
	".pdf": true, ".doc": true, ".docx": true, ".xls": true, ".xlsx": true, ".ppt": true, ".pptx": true,
	".jpg": true, ".jpeg": true, ".png": true, ".gif": true, ".txt": true, ".csv": true, ".rtf": true,
	".htm": true, ".html": true, ".mp4": true, ".mp3": true, ".invoice": true,
}

var archiveExts = map[string]bool{
	".zip": true, ".gz": true, ".tgz": true, ".tar": true, ".rar": true, ".7z": true,
	".bz2": true, ".xz": true, ".cab": true, ".iso": true,
}

func extKind(name string) memberKind {
	ext := strings.ToLower(path.Ext(name))
	switch {
	case execExts[ext]:
		return kindExecutable
	case scriptExts[ext]:
		return kindScript
	}
	return kindOther
}

// doubleExtensionLure reports the disguised name when a member wears a
// benign-looking extension immediately before an executable or script one.
func doubleExtensionLure(name string) bool {
	base := strings.ToLower(path.Base(name))
	last := path.Ext(base)
	if !execExts[last] && !scriptExts[last] {
		return false
	}
	stem := strings.TrimSuffix(base, last)
	prev := path.Ext(stem)
	return lureFirstExts[prev]
}

// pathEscapes reports whether a member name escapes the extraction root: an
// absolute path, a Windows drive path, or any ".." component (Zip-Slip).
func pathEscapes(name string) bool {
	n := strings.ReplaceAll(name, "\\", "/")
	if strings.HasPrefix(n, "/") {
		return true
	}
	if len(n) >= 2 && n[1] == ':' { // C:\...
		return true
	}
	for _, c := range strings.Split(n, "/") {
		if c == ".." {
			return true
		}
	}
	return false
}

func isNestedArchive(name string) bool {
	ext := strings.ToLower(path.Ext(name))
	if ext == ".gz" { // foo.tar.gz counts once as nested
		return true
	}
	return archiveExts[ext]
}

// magicKind classifies up to maxMagicPeek bytes of member content.
func magicKind(b []byte) memberKind {
	if len(b) >= 2 && b[0] == 'M' && b[1] == 'Z' {
		return kindExecutable
	}
	if len(b) >= 4 && b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F' {
		return kindExecutable
	}
	if len(b) >= 4 {
		switch {
		case b[0] == 0xfe && b[1] == 0xed && b[2] == 0xfa && (b[3] == 0xce || b[3] == 0xcf),
			b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe,
			b[0] == 0xca && b[1] == 0xfe && b[2] == 0xba && b[3] == 0xbe:
			return kindExecutable
		}
	}
	if len(b) >= 2 && b[0] == '#' && b[1] == '!' {
		return kindScript
	}
	return kindOther
}

// ── collector ────────────────────────────────────────────────────────────────

// collector accumulates the signals a walk produces, then renders findings.
type collector struct {
	format        string
	members       int
	compressed    int64
	uncompressed  int64
	encrypted     int
	execMembers   int
	scriptMembers int
	traversal     []string
	doubleExt     []string
	nested        []string
	notInspected  string
	truncated     bool
	// Actual-size cross-check state (analyzeZip): the shared counting
	// budget, and the first member whose inflated size materially exceeds
	// its declared size.
	actualBudget int64
	countCapped  bool
	lieName      string
	lieDeclared  int64
	lieActual    int64
	lieCapped    bool
	lieCount     int
	// ooxml holds the findings read out of an Office document's members
	// (ooxml.go); vbaMember names the VBA project they came from.
	ooxml     []Finding
	vbaMember string
}

// addNotInspected records why something was not inspected; the first reason
// is kept for the summary, as a hostile container can produce many.
func (c *collector) addNotInspected(why string) {
	if c.notInspected == "" {
		c.notInspected = why
	}
}

func (c *collector) note(name string, uncompressed, compressed int64, encrypted bool) {
	c.members++
	c.uncompressed = addSat64(c.uncompressed, uncompressed)
	c.compressed = addSat64(c.compressed, compressed)
	if encrypted {
		c.encrypted++
	}
	if pathEscapes(name) {
		c.traversal = append(c.traversal, name)
	}
	if doubleExtensionLure(name) {
		c.doubleExt = append(c.doubleExt, name)
	}
	if isNestedArchive(name) {
		c.nested = append(c.nested, name)
	}
}

func (c *collector) classify(name string, content []byte) memberKind {
	k := extKind(name)
	if k == kindOther && len(content) > 0 {
		k = magicKind(content)
	}
	switch k {
	case kindExecutable:
		c.execMembers++
	case kindScript:
		c.scriptMembers++
	}
	return k
}

func (c *collector) result(r *Result) {
	add := func(class string, score int, tech, detail, evidence string) {
		r.Findings = append(r.Findings, Finding{Class: class, Score: score, Technique: tech, Detail: detail, Evidence: evidence})
	}
	// Decompression bomb, on effective sizes: max(declared, actually
	// inflated) per member, so a header that under-declares its member
	// cannot hide the expansion from this scoring.
	ratio := int64(0)
	if c.compressed > 0 {
		ratio = c.uncompressed / c.compressed
	}
	if (ratio >= bombRatio && c.uncompressed >= bombRatioAbs) || c.uncompressed >= bombAbsolute {
		add("archive.bomb", scoreBomb, "",
			fmt.Sprintf("decompresses to %d bytes from %d (%dx): decompression-bomb profile", c.uncompressed, c.compressed, ratio), "")
	}
	if c.lieCount > 0 {
		atLeast := ""
		if c.lieCapped {
			atLeast = "at least "
		}
		add("archive.size-mismatch", scoreSizeMismatch, techObfuscated,
			fmt.Sprintf("%d member(s) inflate to %smore than their central-directory header declares (first: %q declares %d bytes, inflates to %d): lying size header",
				c.lieCount, atLeast, c.lieName, c.lieDeclared, c.lieActual), firstOf([]string{c.lieName}))
	}
	if c.countCapped {
		c.addNotInspected("actual-size counting budget reached: remaining members were scored on declared sizes only")
	}
	if len(c.traversal) > 0 {
		add("archive.path-traversal", scorePathTraversal, "",
			fmt.Sprintf("%d member name(s) escape the extraction root (Zip-Slip)", len(c.traversal)), firstOf(c.traversal))
	}
	if len(c.doubleExt) > 0 {
		add("archive.lure-double-extension", scoreLureDoubleExt, techMasquerade,
			fmt.Sprintf("%d member(s) wear a benign extension before an executable one", len(c.doubleExt)), firstOf(c.doubleExt))
	}
	switch {
	case c.members == 1 && c.execMembers == 1:
		add("archive.single-executable", scoreSingleExec, techUserExec,
			"the container holds exactly one member and it is an executable (malspam lure profile)", "")
	case c.execMembers > 0:
		add("archive.executable-member", scoreExecMember, "",
			fmt.Sprintf("%d executable member(s) carried inside the container", c.execMembers), "")
	}
	if c.scriptMembers > 0 {
		add("archive.script-member", scoreScriptMember, techUserExec,
			fmt.Sprintf("%d script member(s) (%s) carried inside the container", c.scriptMembers, "js/vbs/hta/ps1/…"), "")
	}
	if c.encrypted > 0 {
		add("archive.encrypted-entry", scoreEncrypted, techObfuscated,
			fmt.Sprintf("%d member(s) are encrypted and cannot be inspected", c.encrypted), "")
	}
	if len(c.nested) > 0 {
		add("archive.nested-archive", scoreNested, techObfuscated,
			fmt.Sprintf("%d nested archive member(s): a layer that must be unwrapped to inspect", len(c.nested)), firstOf(c.nested))
	}
	r.Findings = append(r.Findings, c.ooxml...)
	if c.truncated {
		// Members past the cap are not inspected, so the summary says so
		// rather than reading as a complete walk.
		c.addNotInspected("member cap reached: entries past it were not inspected")
	}
	r.Parsed = &Summary{
		Format: c.format, Members: c.members, Compressed: c.compressed, Uncompressed: c.uncompressed,
		Encrypted: c.encrypted, Executables: c.execMembers, NotInspected: c.notInspected,
		VBAMember: c.vbaMember,
	}
}

func firstOf(s []string) string {
	if len(s) == 0 {
		return ""
	}
	if len(s[0]) > 200 {
		return s[0][:200]
	}
	return s[0]
}

// ── format walks ───────────────────────────────────────────────────────────

func (r *Result) analyzeZip(data []byte, opts Options) {
	c := &collector{format: "zip"}
	defer c.result(r)
	// The member limit is applied to the central directory's records before
	// zip.NewReader materialises one entry per record: that reader appends a
	// *zip.File for every record it reads, so a directory with millions of
	// records would allocate them all before the walk's own cap was consulted.
	// When the pre-count cannot place the directory, zip.NewReader still gets
	// its own attempt: skipping an archive the standard reader opens would
	// turn a parse quirk into an uninspected file.
	if n, located := countZipMembers(data); located && n > maxMembers {
		c.truncated = true
		c.addNotInspected(fmt.Sprintf("zip central directory exceeds the %d-member limit (at least %d entries)", maxMembers, n))
		return
	}
	zr, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		c.notInspected = "zip central directory unreadable: " + err.Error()
		return
	}
	c.actualBudget = maxActualCountBytes
	var office ooxml
	var apk apkInfo
	peeked := 0
	for _, f := range zr.File {
		if c.members >= maxMembers {
			c.truncated = true
			break
		}
		// bit 0 of the general-purpose flag marks an encrypted entry.
		encrypted := f.Flags&0x1 != 0
		declared := clampSize64(f.UncompressedSize64)
		compressed := clampSize64(f.CompressedSize64)
		// Cross-check the declared size against reality: stream the member
		// and count what it actually inflates to (never materialising it),
		// under one shared budget. The peek for magic classification rides
		// the same stream. Encrypted members cannot be counted and keep
		// their declared size.
		effective := declared
		var content []byte
		if !encrypted && !f.FileInfo().IsDir() {
			peekCap := 0
			if peeked < maxMembersPeeked {
				peeked++
				peekCap = maxMagicPeek
			}
			peek, actual, counted, capped := c.countMember(f, declared, compressed, peekCap)
			content = peek
			if counted && actual > effective {
				effective = actual
			}
			if counted && materiallyExceeds(actual, declared) {
				c.noteLie(f.Name, declared, actual, capped)
			}
		}
		c.note(f.Name, effective, compressed, encrypted)
		if f.FileInfo().IsDir() {
			continue
		}
		office.note(f)
		apk.note(f)
		c.classify(f.Name, content)
	}
	// An Office Open XML document: the only zip whose members are opened
	// beyond the magic peek, and only the two that carry code or fetch it.
	if format := office.format(); format != "" {
		c.format = format
		office.inspect(r, c, opts.OLEThreshold)
	} else if apk.isAPK() {
		apk.inspect(c)
	}
}

// ── zip central directory ───────────────────────────────────────────────────
//
// The walk above counts members by checking c.members inside its loop, but by
// then zip.NewReader has already appended a *zip.File for every
// central-directory record, so a directory holding millions of records
// allocates millions of entries before the cap takes effect. These helpers
// read the same records that reader does — signature, name/extra/comment
// lengths, next record — but allocate nothing but a counter, so the member
// limit is decided before the entry list exists.

const (
	zipCDHeaderLen  = 46         // fixed part of a central-directory record
	zipCDNameLen    = 28         // name-length field
	zipCDExtraLen   = 30         // extra-field length field
	zipCDCommentLen = 32         // comment-length field
	zipCDSignature  = 0x02014b50 // "PK\x01\x02"
)

const (
	zipEOCDSignature = 0x06054b50 // "PK\x05\x06"
	zipEOCDLen       = 22         // fixed part of the end-of-central-directory record
	zipEOCDEntries   = 10         // entries on this disk (uint16)
	zipEOCDSize      = 12         // central-directory size (uint32)
	zipEOCDOffset    = 16         // central-directory offset (uint32)
	zipEOCDTailScan  = 65 * 1024  // the record plus the longest comment it may carry
)

const (
	zip64EOCDSignature    = 0x06064b50 // "PK\x06\x06"
	zip64EOCDLen          = 56
	zip64EOCDEntries      = 32
	zip64EOCDSize         = 40
	zip64EOCDOffset       = 48
	zip64LocatorSignature = 0x07064b50 // "PK\x06\x07"
	zip64LocatorLen       = 20
	zip64Saturated16      = 0xffff
	zip64Saturated32      = 0xffffffff
)

// countZipMembers bounds the work zip.NewReader may do. The standard reader
// can preallocate from the declared count and keeps reading consecutive
// records even when they extend beyond the declared directory length. Check
// both counts and both plausible start positions for a prefixed archive.
func countZipMembers(data []byte) (int, bool) {
	eocd := findZipDirectoryEnd(data)
	if eocd < 0 {
		return 0, false
	}
	end := eocd
	offset := uint64(le32(data, end+zipEOCDOffset))
	size := uint64(le32(data, end+zipEOCDSize))
	entries := uint64(le16(data, end+zipEOCDEntries))
	if offset == zip64Saturated32 || size == zip64Saturated32 || entries == zip64Saturated16 {
		loc := end - zip64LocatorLen
		if loc >= 0 && le32(data, loc) == zip64LocatorSignature &&
			le32(data, loc+4) == 0 && le32(data, loc+16) == 1 {
			position := le64(data, loc+8)
			if loc < zip64EOCDLen || position > uint64(loc-zip64EOCDLen) {
				return 0, false
			}
			end = int(position)
			if le32(data, end) != zip64EOCDSignature {
				return 0, false
			}
			offset = le64(data, end+zip64EOCDOffset)
			size = le64(data, end+zip64EOCDSize)
		}
	}
	// The declared count is not trusted as the answer: a forged Zip64 count
	// can claim millions of entries over a single real one (and still agree
	// with it modulo 65536, which is all zip.NewReader compares), so a skip
	// decided on it would leave the real member uninspected. zip.NewReader
	// only preallocates from the declaration when the file is large enough to
	// hold that many records; what it builds per entry follows the real
	// records, and those are what is counted below.
	if size > uint64(end) || offset > uint64(len(data)) {
		return 0, false
	}
	start := end - int(size)
	n := countZipRecords(data, start)
	if offset < uint64(start) && n <= maxMembers {
		n = max(n, countZipRecords(data, int(offset)))
	}
	return n, true
}

func countZipRecords(data []byte, offset int) int {
	if offset < 0 || offset > len(data) {
		return 0
	}
	n := 0
	for p := offset; p <= len(data)-zipCDHeaderLen; {
		if le32(data, p) != zipCDSignature {
			break
		}
		step := zipCDHeaderLen + int(le16(data, p+zipCDNameLen)) +
			int(le16(data, p+zipCDExtraLen)) + int(le16(data, p+zipCDCommentLen))
		if step > len(data)-p {
			break
		}
		p += step
		n++
		if n > maxMembers {
			break
		}
	}
	return n
}

func findZipDirectoryEnd(data []byte) int {
	start := max(0, len(data)-zipEOCDTailScan)
	for i := len(data) - zipEOCDLen; i >= start; i-- {
		if le32(data, i) == zipEOCDSignature {
			comment := int(le16(data, i+zipEOCDLen-2))
			if comment <= len(data)-i-zipEOCDLen {
				return i
			}
			return -1
		}
	}
	return -1
}

// clampSize64 narrows a declared 64-bit size to a sum-safe int64.
func clampSize64(v uint64) int64 {
	const maxSafe = int64(1) << 62
	if v > uint64(maxSafe) {
		return maxSafe
	}
	return int64(v)
}

// addSat64 adds non-negative sizes with saturation so hostile members cannot
// wrap cumulative totals negative and evade decompression-bomb thresholds.
func addSat64(a, b int64) int64 {
	if b <= 0 {
		return a
	}
	if a > math.MaxInt64-b {
		return math.MaxInt64
	}
	return a + b
}

func clampIntSize(v int64) int {
	if v > math.MaxInt {
		return math.MaxInt
	}
	if v < 0 {
		return 0
	}
	return int(v)
}

// lieTolerance is how far actual may exceed declared before it is a lie
// rather than rounding: 1 MiB flat, or a tenth of a large declared size.
func lieTolerance(declared int64) int64 {
	tol := int64(1 << 20)
	if tenth := declared / 10; tenth > tol {
		tol = tenth
	}
	return tol
}

func materiallyExceeds(actual, declared int64) bool {
	return actual > declared+lieTolerance(declared)
}

// noteLie records the first materially-lying member as evidence and counts
// all of them.
func (c *collector) noteLie(name string, declared, actual int64, capped bool) {
	c.lieCount++
	if c.lieCount == 1 {
		c.lieName, c.lieDeclared, c.lieActual, c.lieCapped = name, declared, actual, capped
	}
}

// countMember streams one member, counting its inflated bytes against the
// collector's shared budget and capturing up to peekCap leading bytes for
// magic classification. Nothing is materialised beyond the peek. Counting
// stops early once the bomb profile is already proven for this member
// (actual past the ratio floor at bomb ratio) or when the shared budget is
// spent; capped reports that the returned actual is a lower bound. counted
// is false only when the member cannot be opened at all.
//
// The stream is inflated directly from the raw compressed bytes, NOT via
// f.Open(): the standard reader's checksum wrapper refuses any read that
// crosses the declared uncompressed size and discards it, which is exactly
// the lying-header case this count exists to catch. A member with a
// compression method other than store/deflate keeps the old peek-only
// behaviour (counted=false, scored on its declared size).
func (c *collector) countMember(f *zip.File, declared, compressed int64, peekCap int) (peek []byte, actual int64, counted bool, capped bool) {
	if f.Method != zip.Store && f.Method != zip.Deflate {
		if peekCap == 0 {
			return nil, 0, false, false
		}
		rc, err := f.Open()
		if err != nil {
			return nil, 0, false, false
		}
		defer rc.Close()
		buf := make([]byte, peekCap)
		n, err := io.ReadFull(rc, buf)
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, io.ErrUnexpectedEOF) {
			return buf[:n], 0, false, false
		}
		return buf[:n], 0, false, false
	}
	raw, err := f.OpenRaw()
	if err != nil {
		return nil, 0, false, false
	}
	var rc io.Reader = raw
	if f.Method == zip.Deflate {
		fr := flate.NewReader(raw)
		defer fr.Close()
		rc = fr
	}
	tol := lieTolerance(declared)
	var buf [32 << 10]byte
	for {
		if c.actualBudget <= 0 {
			c.countCapped = true
			return peek, actual, true, true
		}
		if compressed > 0 && actual >= bombRatioAbs && actual > declared+tol && actual/compressed >= bombRatio {
			return peek, actual, true, true
		}
		chunk := int64(len(buf))
		if chunk > c.actualBudget {
			chunk = c.actualBudget
		}
		n, rerr := rc.Read(buf[:chunk])
		if n > 0 {
			actual += int64(n)
			c.actualBudget -= int64(n)
			if len(peek) < peekCap {
				peek = append(peek, buf[:min(n, peekCap-len(peek))]...)
			}
		}
		if rerr != nil {
			return peek, actual, true, capped
		}
		if n == 0 {
			return peek, actual, true, capped
		}
	}
}

func (r *Result) analyzeTar(data []byte) {
	c := &collector{format: "tar"}
	defer c.result(r)
	c.walkTar(bytes.NewReader(data), int64(len(data)))
}

func (c *collector) walkTar(rd io.Reader, compressedSize int64) {
	tr := tar.NewReader(rd)
	// A tar carries no global compressed size per member; attribute the stream's
	// compressed size once so the bomb ratio is meaningful for tar.gz callers.
	c.compressed += compressedSize
	for c.members < maxMembers {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			c.notInspected = "tar stream error: " + err.Error()
			break
		}
		c.note(hdr.Name, hdr.Size, 0, false)
		if hdr.Typeflag != tar.TypeReg && hdr.Typeflag != tar.TypeRegA {
			continue
		}
		buf := make([]byte, maxMagicPeek)
		n, _ := io.ReadFull(io.LimitReader(tr, maxMagicPeek), buf)
		c.classify(hdr.Name, buf[:n])
	}
}

func (r *Result) analyzeGzip(data []byte) {
	c := &collector{format: "gzip"}
	defer c.result(r)
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		c.notInspected = "gzip header unreadable: " + err.Error()
		return
	}
	defer gr.Close()
	// Decompress a bounded prefix to classify the inner stream and measure the
	// expansion ratio. A real bomb trips the cap and is reported as one.
	limited := io.LimitReader(gr, maxDecompress+1)
	head := make([]byte, 512)
	hn, _ := io.ReadFull(limited, head)
	head = head[:hn]
	name := gzipName(data)

	if looksLikeTar(head) {
		c.format = "tar.gz"
		// Re-open and stream the inner tar from the start, bounded.
		gr2, err := gzip.NewReader(bytes.NewReader(data))
		if err == nil {
			defer gr2.Close()
			c.walkTar(io.LimitReader(gr2, maxDecompress), int64(len(data)))
		}
		return
	}
	// Single-stream gzip (foo.gz): drain the rest to size it, bounded.
	rest, _ := io.Copy(io.Discard, limited)
	c.members = 1
	c.compressed = int64(len(data))
	c.uncompressed = int64(len(head)) + rest
	if c.uncompressed > maxDecompress {
		c.uncompressed = maxDecompress
		c.notInspected = "gzip body exceeds the decompression cap"
	}
	c.classify(name, head)
}

func looksLikeTar(head []byte) bool {
	// A tar block is 512 bytes with "ustar" at offset 257; the gzip prefix we
	// read is 512, so the magic is visible when the inner stream is a tar.
	return len(head) >= 262 && string(head[257:262]) == "ustar"
}

func gzipName(data []byte) string {
	// FNAME (flag bit 3) stores the original name after the 10-byte header.
	if len(data) < 11 || data[3]&0x08 == 0 {
		return "gzip-member"
	}
	end := bytes.IndexByte(data[10:], 0)
	if end < 0 || end > 256 {
		return "gzip-member"
	}
	return string(data[10 : 10+end])
}

// ── little-endian field readers ──────────────────────────────────────────────
//
// Every record field is read through these, so a hostile length field can never
// index past the buffer: an out-of-range read returns 0.

func le16(b []byte, off int) uint16 {
	if off < 0 || off+2 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint16(b[off:])
}

func le32(b []byte, off int) uint32 {
	if off < 0 || off+4 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint32(b[off:])
}

func le64(b []byte, off int) uint64 {
	if off < 0 || off+8 > len(b) {
		return 0
	}
	return binary.LittleEndian.Uint64(b[off:])
}
