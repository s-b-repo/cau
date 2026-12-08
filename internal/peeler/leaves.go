package peeler

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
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
	case "", "gzip", "zlib", "bzip2", "zip", "flate", "carve":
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

// keepCarrierRuns decodes the base64 runs a text carrier hides and keeps each
// plausible decode as a leaf, at the root only. Bounded the way the rest of
// the walk is: the longest few runs, the run's own budget, and the same
// plausibility gate the base layers use — a run that decodes to a known format
// or to clean text is content, and anything else is a PGP armor block in a
// README.
func (st *peel) keepCarrierRuns(path []string, blob []byte) {
	if st.p.leafBytes <= 0 || len(blob) < minCarveRun || printableFraction(window(blob)) < 0.85 {
		return
	}
	runs := base64Runs(blob)
	if len(runs) == 0 {
		return
	}
	carved := append(append([]string(nil), path...), "carve>base64")
	budget := min(st.budget.remainingOutput(), int64(st.p.leafBytes)*maxLeaves)
	for i, run := range runs {
		if i >= maxCarveRuns || st.halted() || budget <= 0 {
			break
		}
		data, err := decodeCarrierRun(run, budget)
		if err != nil || len(data) < minLayerLen/2 || !plausible(data) {
			continue
		}
		budget -= int64(len(data))
		st.keepLeaf(data, hashOf(data), carved, 1, "")
	}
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
