package peeler

import (
	"bytes"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"encoding/hex"
	"sort"
	"strings"
)

// Leaf is one decoded blob at the bottom of the tree: a payload the walk
// identified, or the last thing a chain decoded to. It is what the indicators
// that run over the file itself never saw. Data is a copy, cut to the caller's
// byte allowance.
type Leaf struct {
	// Signature is the path that led here, e.g. "base64>gzip".
	Signature string
	// Terminal is what the walk took the leaf for, or "" when it could not say.
	Terminal Outcome
	// Depth is the number of layers peeled to reach it.
	Depth int
	Data  []byte
	// Truncated reports that Data is the head of a longer leaf.
	Truncated bool
}

// Encoded reports whether the chain that reached this leaf included an
// encoding or a substitution: the layers that hide content deliberately.
//
// Compression and archives are packaging: a gzipped README is a gzipped
// README, and a rule that matches the text inside it is a statement about the
// document, not about the sample. A caller that rescans leaves wants the
// deliberate ones.
func (l Leaf) Encoded() bool {
	for _, step := range strings.Split(l.Signature, ">") {
		if isEncoding(step) {
			return true
		}
	}
	return false
}

// isEncoding reports whether a chain step is a deliberate encoding or
// substitution rather than packaging.
func isEncoding(step string) bool {
	switch step {
	case "", "gzip", "zlib", "bzip2", "xz", "zstd", "zip", "flate", "carve":
		return false
	}
	return true
}

// maxLeaves bounds how many leaves one result carries, so a rescan costs a
// fixed number of passes whatever the shape of the tree.
const maxLeaves = 8

// leafRef points at a leaf while the walk runs. The copy is made once, at the end.
type leafRef struct {
	blob  []byte
	hash  [32]byte
	sig   string
	depth int
	term  Outcome
}

// before orders leaves: deepest first, an identified payload ahead of an
// unidentified one, then by path and content. It is a total order, so the leaves
// kept do not depend on which branch finished first.
func (a leafRef) before(b leafRef) bool {
	if a.depth != b.depth {
		return a.depth > b.depth
	}
	if (a.term != "") != (b.term != "") {
		return a.term != ""
	}
	if a.sig != b.sig {
		return a.sig < b.sig
	}
	return bytes.Compare(a.hash[:], b.hash[:]) < 0
}

func (st *peel) keepLeaf(blob []byte, hash [32]byte, path []string, depth int, term Outcome) {
	if st.p.leafBytes <= 0 || len(blob) == 0 {
		return
	}
	ref := leafRef{blob: blob, hash: hash, sig: strings.Join(path, ">"), depth: depth, term: term}
	st.mu.Lock()
	defer st.mu.Unlock()
	if len(st.leaves) == maxLeaves && !ref.before(st.leaves[maxLeaves-1]) {
		return
	}
	st.leaves = append(st.leaves, ref)
	sort.Slice(st.leaves, func(i, j int) bool { return st.leaves[i].before(st.leaves[j]) })
	if len(st.leaves) > maxLeaves {
		st.leaves = st.leaves[:maxLeaves]
	}
}

// keepCarrierRuns decodes base64 (contiguous or line-wrapped), hex, and base32
// runs hidden inside a carrier (even behind binary filler past the first 4 KiB)
// and keeps each plausible decode as a leaf at the root. Bounded by
// maxCarveRuns, per-leaf budget, and the plausibility gate so ordinary binaries
// and README armor blocks stay fast and quiet.
func (st *peel) keepCarrierRuns(path []string, blob []byte) {
	if st.p.leafBytes <= 0 || len(blob) < minCarveRun {
		return
	}
	// Bound scanning on huge blobs to the first 4 MiB so carrier carving stays
	// linear and predictable even on large multi-megabyte binaries.
	const maxCarrierScan = 4 << 20
	scan := blob
	if len(scan) > maxCarrierScan {
		scan = scan[:maxCarrierScan]
	}
	budget := min(st.budget.remainingOutput(), int64(st.p.leafBytes)*maxLeaves)

	// 1) Base64 runs (contiguous and line-wrapped >= 32 chars/line).
	b64Runs := base64CarrierRuns(scan)
	carvedB64 := append(append([]string(nil), path...), "carve>base64")
	for i, run := range b64Runs {
		if i >= maxCarveRuns || st.halted() || budget <= 0 {
			break
		}
		data, err := decodeCarrierRun(run, budget)
		if err != nil || len(data) < minLayerLen/2 || !plausible(data) {
			continue
		}
		budget -= int64(len(data))
		st.keepLeaf(data, hashOf(data), carvedB64, 1, "")
	}

	// 2) Hex runs (>= 96 hex digits, even length).
	if budget > 0 && !st.halted() {
		carvedHex := append(append([]string(nil), path...), "carve>hex")
		for i, run := range hexCarrierRuns(scan) {
			if i >= maxCarveRuns/2 || st.halted() || budget <= 0 {
				break
			}
			if int64(len(run)/2) > budget {
				continue
			}
			data := make([]byte, hex.DecodedLen(len(run))) // audit:ok len(run)/2 <= budget checked above
			if n, err := hex.Decode(data, run); err == nil && n >= minLayerLen/2 && plausible(data[:n]) {
				budget -= int64(n)
				st.keepLeaf(data[:n], hashOf(data[:n]), carvedHex, 1, "")
			}
		}
	}

	// 3) Base32 runs (>= 96 base32 chars).
	if budget > 0 && !st.halted() {
		carvedB32 := append(append([]string(nil), path...), "carve>base32")
		for i, run := range base32CarrierRuns(scan) {
			if i >= maxCarveRuns/4 || st.halted() || budget <= 0 {
				break
			}
			maxOut := base32.StdEncoding.DecodedLen(len(run))
			if int64(maxOut) > budget {
				continue
			}
			dst := make([]byte, maxOut)
			for _, enc := range []*base32.Encoding{base32.StdEncoding, base32.StdEncoding.WithPadding(base32.NoPadding)} {
				if n, err := enc.Decode(dst, run); err == nil && n >= minLayerLen/2 && plausible(dst[:n]) {
					budget -= int64(n)
					st.keepLeaf(dst[:n], hashOf(dst[:n]), carvedB32, 1, "")
					break
				}
			}
		}
	}
}

// base64CarrierRuns collects both contiguous base64 runs and multi-line wrapped
// base64 blocks (e.g. 64/76-char MIME lines separated by \r or \n).
func base64CarrierRuns(b []byte) [][]byte {
	runs := base64Runs(b)
	// Also scan for wrapped base64 blocks (multiple consecutive lines of >= 32
	// base64 chars separated only by \r/\n).
	if bytes.IndexByte(b, '\n') >= 0 {
		var cur []byte
		lineLen := 0
		lines := 0
		flush := func() {
			if lines >= 2 && len(cur) >= minCarveRun && len(cur) < len(b) {
				cp := make([]byte, len(cur))
				copy(cp, cur)
				runs = append(runs, cp)
			}
			cur = cur[:0]
			lineLen = 0
			lines = 0
		}
		for i := 0; i < len(b); i++ {
			c := b[i]
			switch {
			case base64Byte(c) || c == '=':
				cur = append(cur, c)
				lineLen++
			case c == '\r':
				continue
			case c == '\n':
				if lineLen >= 32 {
					lines++
					lineLen = 0
				} else {
					flush()
				}
			default:
				flush()
			}
		}
		if lineLen >= 8 && lines >= 1 {
			lines++
		}
		flush()
		sort.SliceStable(runs, func(i, j int) bool { return len(runs[i]) > len(runs[j]) })
	}
	return runs
}

func isHexByte(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func hexCarrierRuns(b []byte) [][]byte {
	const minHexCarrier = 96
	var runs [][]byte
	for i := 0; i < len(b); {
		if !isHexByte(b[i]) {
			i++
			continue
		}
		start := i
		for i < len(b) && isHexByte(b[i]) {
			i++
		}
		n := i - start
		if n == len(b) {
			return nil
		}
		if n >= minHexCarrier && n%2 == 0 {
			runs = append(runs, b[start:i])
		}
	}
	sort.SliceStable(runs, func(i, j int) bool { return len(runs[i]) > len(runs[j]) })
	return runs
}

func isBase32Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= '2' && c <= '7')
}

func base32CarrierRuns(b []byte) [][]byte {
	const minB32Carrier = 96
	var runs [][]byte
	for i := 0; i < len(b); {
		if !isBase32Byte(b[i]) {
			i++
			continue
		}
		start := i
		for i < len(b) && isBase32Byte(b[i]) {
			i++
		}
		for pad := 0; pad < 6 && i < len(b) && b[i] == '='; pad++ {
			i++
		}
		n := i - start
		if n == len(b) {
			return nil
		}
		if n >= minB32Carrier {
			runs = append(runs, b[start:i])
		}
	}
	sort.SliceStable(runs, func(i, j int) bool { return len(runs[i]) > len(runs[j]) })
	return runs
}

// decodeCarrierRun decodes one base64 run (standard or URL-safe, padded or raw)
// within limit bytes, without copying the run to a string.
func decodeCarrierRun(run []byte, limit int64) ([]byte, error) {
	maxOut := base64.StdEncoding.DecodedLen(len(run))
	if int64(maxOut) > limit {
		return nil, errBombCap
	}
	dst := make([]byte, maxOut)
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding,
		base64.URLEncoding, base64.RawURLEncoding,
	} {
		if n, err := enc.Decode(dst, run); err == nil {
			return dst[:n], nil
		}
	}
	return nil, ErrNotThisLayer
}

// hashOf is the walk's blob hash, for a leaf that did not come from a node.
func hashOf(b []byte) [32]byte { return sha256.Sum256(b) }

// finishLeaves copies the kept leaves out, sharing the byte allowance evenly.
func (st *peel) finishLeaves() []Leaf {
	st.mu.Lock()
	refs := st.leaves
	st.leaves = nil
	st.mu.Unlock()
	if len(refs) == 0 {
		return nil
	}
	share := st.p.leafBytes / len(refs)
	out := make([]Leaf, 0, len(refs))
	for _, r := range refs {
		n := min(len(r.blob), share)
		if n == 0 {
			continue
		}
		out = append(out, Leaf{
			Signature: r.sig, Terminal: r.term, Depth: r.depth,
			Data: append([]byte(nil), r.blob[:n]...), Truncated: n < len(r.blob),
		})
	}
	return out
}
