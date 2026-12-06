// Package prefilter skips regular expressions that cannot match, without running
// them.
//
// Go's regexp is linear but slow, and a detector that runs hundreds of expressions
// over a file spends nearly all its time proving that most of them don't match. Yet
// most expressions can only match text containing some literal: `\bsystem\s*\(`
// needs "system". So each expression is reduced to a necessary condition, and one
// pass of an automaton over the text finds which conditions hold. Only those
// expressions are run.
//
// The contract is that a skip is never wrong: if an expression matches a text, then
// May reports true for it. Reporting true for one that doesn't match costs only the
// run it would have had anyway. Everything here leans that way: any construct not
// understood contributes no condition, and an expression with no condition is always
// run, so what this can get wrong is speed and never a result.
//
// Three things make that contract less obvious than it looks, and each is handled
// deliberately. Case folding: (?i)s also matches U+017F and (?i)k also matches
// U+212A, which lowercasing does not turn into s and k, so the text is folded with
// exactly those two added. Non-ASCII literals: their folding is not tracked, so a
// literal is cut at any such rune and only its ASCII runs are used. Invalid UTF-8:
// the automaton works on bytes, and the ASCII needles it looks for can't be inside
// a multi-byte sequence, so invalid input can't hide one.
//
// A condition is a list of terms, and a term is a list of needle-sets. A text
// satisfies a term when it holds at least one needle from every set, and it
// satisfies the condition when it satisfies any one term. A match must satisfy one
// of the terms: it holds a match of each concatenated part and of one branch of each
// alternation, and each of those carries its needles. So a text that satisfies no
// term holds no match, and skipping the expression is exact.
//
// Terms are what a concatenation buys. `(?:nc|ncat|netcat)[^\n]{0,80}\s-[ec]` needs
// one of nc/ncat/netcat and a shell word beside it: gated on one literal chosen for
// being long ("-e", which every date carries), the expression ran on nearly every
// file; gated on both, it runs on almost none. The sets inside a term are the
// alternations, which stay disjunctions because a match need only take one branch.
package prefilter

import (
	"bytes"
	"regexp/syntax"
	"strings"
	"sync"
)

// minNeedle is the shortest string worth looking for. A single byte holds in almost
// every file, which costs automaton hits and saves nothing. Two letters often do
// too, but an alternation is only as selective as its worst branch, and `sh` in one
// branch would otherwise leave a whole expression with no condition at all.
const minNeedle = 2

// maxTerms caps the alternatives one condition carries. A condition with more of
// them than this is collapsed into a single needle-set — sound, and no weaker than
// the one-literal condition the package used to reduce every expression to. It is
// deliberately generous: collapsing is what lets a two-letter needle from one branch
// ("io" of `\.ngrok(?:-free)?\.(?:io|app|dev)`) speak for a whole expression, and
// with the cap that high only a pathological expression is collapsed at all.
const maxTerms = 512

// A condition is built over literals, then translated to needle ids.

// needle is a literal a match must contain, with what the parser put beside it.
//
// A bound means a `\b` sat there, so the literal must start (or end) at a word
// boundary rather than wherever it happens to appear. The distinction is the
// whole point: "sync" holds the literal "nc" but not a `\bnc`, and "shell" holds
// "sh" but not a `sh\b`, so a gate that only knew substrings had to let both
// through. Without the bounds the netcat vector's `\b(?:nc|ncat|netcat)…sh\b`
// reduces to "contains nc and sh", which two-thirds of a corpus of prose
// documents satisfies.
//
// The bound is a property of the literal's edge byte, so it is only recorded
// when that byte is a word byte: `\b` beside a literal starting with "." or "/"
// asks for the opposite (a word byte next to it), which a plain "not a word
// byte" test would reject. Recording nothing there is sound and loses only
// selectivity.
type needle struct {
	text       string
	leftBound  bool
	rightBound bool
}

// set is one needle-set of a term: the text must hold at least one of its
// needles for the term to hold.
type set []needle

// clause is a conjunction of sets, all of which must hold.
type clause []set

// condition holds when any one of its clauses holds.
type condition []clause

// Set is the compiled condition of a list of expressions, in order. It is immutable
// once built, and safe for concurrent use.
type Set struct {
	count int
	// cond[i] holds the necessary condition of expression i, with each literal
	// replaced by the id it has in the automaton. A nil entry means nothing is
	// known and the expression always runs.
	cond []rcond

	class   [256]uint8
	classes int32
	next    []int32   // premultiplied; negative means the state has outputs
	out     [][]int32 // needle ids that end at this state

	needles []needle // needle id -> literal and its bounds
	bools   sync.Pool
}

// rset is one needle-set at run time, by automaton id.
type rset []int32

// rclause is a clause at run time: every set in it must hold.
type rclause []rset

// rcond is a condition at run time: any one of its clauses holding is enough.
type rcond []rclause

// Hits says which expressions may match one text.
type Hits struct {
	set  *Set
	seen []bool // which needles the text holds, indexed as s.needles
}

// May reports whether expression i can match the text. False is a proof that it
// can't. True says nothing.
func (h Hits) May(i int) bool {
	if h.seen == nil || h.set.cond[i] == nil {
		return true // no expression known, or no condition known: it always runs
	}
	for _, c := range h.set.cond[i] {
		if h.holds(c) {
			return true
		}
	}
	return false
}

// holds reports whether every set of the clause has a needle the text holds. A
// clause with no sets holds trivially: it was built with no constraint.
func (h Hits) holds(c rclause) bool {
	for _, g := range c {
		found := false
		for _, id := range g {
			if h.seen[id] {
				found = true
				break
			}
		}
		if !found {
			return false
		}
	}
	return true
}

// MayAll reports whether every expression in [from, from+n) can match.
func (h Hits) MayAll(from, n int) bool {
	if h.seen == nil {
		return true
	}
	for i := from; i < from+n; i++ {
		if !h.May(i) {
			return false
		}
	}
	return true
}

// Release returns the Hits to the Set. It must not be used afterwards.
func (h Hits) Release() {
	if h.seen != nil {
		h.set.bools.Put(&h.seen)
	}
}

// New builds the condition of each expression, which must be valid. An expression
// that can't be parsed gets no condition rather than a failure, because the caller
// has compiled it already and this is only an optimisation.
func New(exprs []string) *Set {
	s := &Set{count: len(exprs)}
	var lit []needle
	litID := map[needle]int32{}
	needleID := func(n needle) int32 {
		id, ok := litID[n]
		if !ok {
			id = int32(len(lit))
			litID[n] = id
			lit = append(lit, n)
		}
		return id
	}
	s.cond = make([]rcond, len(exprs))
	for i, expr := range exprs {
		c := conditionOf(expr)
		if c == nil {
			continue // no condition: the expression always runs
		}
		cs := make(rcond, 0, len(c))
		for _, cl := range c {
			rc := make(rclause, 0, len(cl))
			for _, st := range cl {
				ids := make(rset, 0, len(st))
				for _, n := range st {
					ids = append(ids, needleID(n))
				}
				rc = append(rc, ids)
			}
			cs = append(cs, rc)
		}
		s.cond[i] = cs
	}
	s.needles = lit
	s.build()
	s.bools.New = func() any {
		b := make([]bool, len(lit))
		return &b
	}
	return s
}

func conditionOf(expr string) condition {
	re, err := syntax.Parse(expr, syntax.Perl)
	if err != nil {
		return nil
	}
	return clausesOf(re.Simplify())
}

// piece is one part of a concatenation with what sits beside it. The bounds
// come from a `\b` in the sub list, which constrains the literal at the edge of
// whatever the part turns out to be.
type piece struct {
	re         *syntax.Regexp
	leftBound  bool
	rightBound bool
}

// concatCondition is the condition of a concatenation: every part has to match,
// so what each part needs is needed together, and a `\b` beside one part reaches
// the literal at that part's edge. A part that is itself an alternation gives one
// clause per branch rather than one loose set of every needle it has.
func concatCondition(re *syntax.Regexp, outerLeft, outerRight bool) condition {
	if outerLeft || outerRight {
		// The boundary reaches the piece at the matching edge of this concat.
		pieces := concatPieces(re)
		if len(pieces) == 0 {
			return nil
		}
		if outerLeft {
			pieces[0].leftBound = true
		}
		if outerRight {
			if n := len(pieces); n > 0 {
				pieces[n-1].rightBound = true
			}
		}
		return concatOf(pieces)
	}
	return concatOf(concatPieces(re))
}

// concatOf is the cross product over the pieces of a concatenation.
func concatOf(pieces []piece) condition {
	clauses := condition{{}} // the identity: nothing required yet
	var parts []set          // each part's needle union, for the collapse below
	for _, p := range pieces {
		c := clausesOfBounds(nil, p.re, p.leftBound, p.rightBound)
		if c == nil {
			continue // an unconstrained part needs no needle
		}
		parts = append(parts, union(c))
		var next condition
		for _, have := range clauses {
			for _, add := range c {
				joined := make(clause, 0, len(have)+len(add))
				joined = append(joined, have...)
				joined = append(joined, add...)
				next = append(next, joined)
				if len(next) > maxTerms {
					// A cross product can only grow; collapsing to one set per
					// part keeps every part's literals required and is still a
					// far better gate than one union of them all.
					return condition{parts}
				}
			}
		}
		clauses = next
	}
	if len(clauses) == 0 || len(clauses[0]) == 0 {
		return nil
	}
	return clauses
}

// concatPieces returns the parts of a concatenation, each with the word boundary
// the sub list puts on its edges, and with the parser's prefix factoring folded
// back in.
//
// regexp/syntax factors a common prefix out of an alternation, so the vector
// table's `(?:nc|ncat|netcat)` parses as `n(?:c(?:|at)|etcat)`: the literals that
// carry the selectivity are scattered one rune at a time, and every rune is
// below minNeedle, so the whole part looks unconstrained and a gate that should
// require `netcat` degrades to whatever the rest of the expression still has. A
// run of short literals in front of an alternation is pushed back into each of
// its branches — which is where the parser took it from — so `nc` and `netcat`
// are whole again. Folding is only ever a rewrite into an equivalent form: every
// literal it produces is one any match of the part contains.
//
// A boundary on the folded run travels with it, because the byte the `\b` was
// found beside is now inside the merged literal: `\b(?:nc|ncat|netcat)` factors
// to `\bn(?:c(?:|at)|etcat)`, and the `\b` is beside the `n`, so `nc` and
// `netcat` inherit it.
func concatPieces(re *syntax.Regexp) []piece {
	subs := re.Sub
	out := make([]piece, 0, len(subs))
	// The short-literal run waiting in front of an alternation, and the bounds
	// the sub list put on its edges.
	var run []rune // the short-literal run waiting in front of an alternation
	var runLeft, runRight bool
	flush := func() {
		if len(run) > 0 {
			out = append(out, piece{&syntax.Regexp{Op: syntax.OpLiteral, Flags: re.Flags, Rune: run}, runLeft, runRight})
			run = nil
			runLeft, runRight = false, false
		}
	}
	for i, sub := range subs {
		if sub.Op == syntax.OpWordBoundary {
			// It is the right bound of the piece before it, if one has been
			// emitted or collected. `left` for the piece after it is read from
			// subs[i-1] below, so a marker with nothing before it is not a right
			// bound of anything: it is the left bound of what follows.
			if n := len(out); n > 0 {
				out[n-1].rightBound = true
			} else if len(run) > 0 {
				runRight = true
			}
			continue
		}
		left := i > 0 && subs[i-1].Op == syntax.OpWordBoundary
		right := i+1 < len(subs) && subs[i+1].Op == syntax.OpWordBoundary
		if sub.Op == syntax.OpLiteral && len(sub.Rune) < minNeedle {
			if len(run) == 0 {
				runLeft = left // only the first literal of the run carries it
			}
			run = append(run, sub.Rune...)
			runRight = runRight || right
			continue
		}
		// The merge is tried before the run is flushed, because a run in front
		// of an alternation is the parser's factored prefix, not a part of its
		// own: flushing first would leave the prefix as a one-rune literal,
		// which is below minNeedle and contributes nothing.
		if len(run) > 0 && sub.Op == syntax.OpAlternate {
			if merged, ok := prependToBranches(run, sub, runLeft, runRight); ok {
				out = append(out, merged)
				run = nil
				runLeft, runRight = false, false
				continue
			}
		}
		flush()
		out = append(out, piece{sub, left, right})
	}
	flush()
	return out
}

// prependToBranches prefixes alt's branches with lit, or reports that a branch
// does not start with a literal and so cannot take the prefix. Only the leading
// literal of each branch is touched; the rest of the branch follows unchanged.
// The bounds travel with the prefix because the bytes they constrain are now
// inside the merged literal.
func prependToBranches(lit []rune, alt *syntax.Regexp, left, right bool) (piece, bool) {
	wordBoundary := func() *syntax.Regexp { return &syntax.Regexp{Op: syntax.OpWordBoundary} }
	branches := make([]*syntax.Regexp, 0, len(alt.Sub))
	for _, b := range alt.Sub {
		var lead *syntax.Regexp
		rest := []*syntax.Regexp{}
		switch {
		case b.Op == syntax.OpLiteral:
			lead = &syntax.Regexp{Op: syntax.OpLiteral, Flags: b.Flags, Rune: append(append([]rune{}, lit...), b.Rune...)}
		case b.Op == syntax.OpConcat && len(b.Sub) > 0 && b.Sub[0].Op == syntax.OpLiteral:
			first := b.Sub[0]
			lead = &syntax.Regexp{Op: syntax.OpLiteral, Flags: first.Flags, Rune: append(append([]rune{}, lit...), first.Rune...)}
			rest = b.Sub[1:]
		default:
			return piece{}, false
		}
		// The literal's own bounds are with it; the run's bounds belong to the
		// bytes it just merged with, so both are marked.
		subs := []*syntax.Regexp{}
		if left {
			subs = append(subs, wordBoundary())
		}
		subs = append(subs, lead)
		if right {
			subs = append(subs, wordBoundary())
		}
		subs = append(subs, rest...)
		branches = append(branches, &syntax.Regexp{Op: syntax.OpConcat, Flags: b.Flags, Sub: subs})
	}
	return piece{&syntax.Regexp{Op: syntax.OpAlternate, Flags: alt.Flags, Sub: branches}, false, false}, true
}

// conditionsOf is the condition of a bare literal, bounds aside.
func conditionsOf(re *syntax.Regexp) condition {
	n := longestASCII(re.Rune)
	if len(n) < minNeedle {
		return nil
	}
	return condition{{set{{text: n}}}}
}

// boundNeedles sets the word bounds on every needle of a condition clause. The
// needles all come out of one literal, so the edge the `\b` constrains is the
// same for each.
//
// A bound is only recorded when the needle's edge byte is a word byte. `\b`
// asks that exactly one of the two bytes beside it is a word byte, so beside a
// needle that *starts* with a word byte it requires "not a word byte" before it
// — which is the test occursStr performs — while beside a needle that starts
// with anything else it requires the opposite, a word byte before it. Recording
// nothing there is sound and loses only selectivity: the gate accepts text the
// regex would refuse, which is the direction that cannot skip a match.
func boundNeedles(c condition, left, right bool) condition {
	if !left && !right {
		return c
	}
	for i := range c {
		for j := range c[i] {
			for k := range c[i][j] {
				n := &c[i][j][k]
				text := n.text
				if last := len(text) - 1; last >= 0 {
					if left && decidableEdge(text[0]) {
						n.leftBound = true
					}
					if right && decidableEdge(text[last]) {
						n.rightBound = true
					}
				}
			}
		}
	}
	return c
}

// decidableEdge reports whether a `\b` beside this needle byte can be decided
// by looking at the bytes either side of it. Go's case-insensitive matching
// folds 's' to U+017F and 'k' to U+212A, and neither of those is an ASCII word
// byte, so a needle that ends in 's' can match a word byte or a non-word byte
// at that position and the boundary question changes with it. Nothing can be
// concluded, so the bound is dropped — which is sound and loses selectivity
// rather than skipping a match.
func decidableEdge(b byte) bool {
	if !isWordByte(b) {
		return false
	}
	return b != 's' && b != 'k'
}

// clausesOf returns the necessary condition of re, or nil when nothing is known.
func clausesOf(re *syntax.Regexp) condition { return clausesOfBounds(nil, re, false, false) }

// clausesOfBounds is clausesOf with the word boundary an enclosing concatenation
// places on this node's edges. A boundary an outer concat leaves applies to the
// literal at this node's own edge, because that is the byte the `\b` sits beside.
//
// lit, when set, is the literal node the boundary was found next to, so a
// synthetic node built by the prefix folding can carry its bounds without the
// parse tree recording them.
func clausesOfBounds(lit *syntax.Regexp, re *syntax.Regexp, left, right bool) condition {
	switch re.Op {
	case syntax.OpLiteral:
		c := conditionsOf(re)
		if c == nil {
			return nil
		}
		return boundNeedles(c, left, right)
	case syntax.OpCapture:
		return clausesOfBounds(lit, re.Sub[0], left, right)
	case syntax.OpPlus:
		return clausesOfBounds(lit, re.Sub[0], left, right)
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return clausesOfBounds(lit, re.Sub[0], left, right)
		}
	case syntax.OpConcat:
		// A boundary on this concat as a whole belongs to the literal at its
		// own edge: the first piece, or the last.
		return concatCondition(re, left, right)

	case syntax.OpAlternate:
		// Any branch may be the one that matches, so each contributes its own
		// clause. A branch that could match with no known literal makes the whole
		// alternation unconstrained, because that branch might be the one. A
		// boundary on the alternation as a whole reaches every branch's own edge.
		var out condition
		for _, sub := range re.Sub {
			c := clausesOfBounds(lit, sub, left, right)
			if c == nil {
				return nil
			}
			out = append(out, c...)
		}
		if len(out) == 0 {
			return nil
		}
		if len(out) > maxTerms {
			return condition{{union(out)}}
		}
		return out
	}
	return nil
}

// union is every needle of a list of clauses, as one set.
func union(c condition) set {
	var all set
	for _, cl := range c {
		for _, st := range cl {
			all = append(all, st...)
		}
	}
	return dedupe(all)
}

func dedupe(c set) set {
	seen := map[needle]bool{}
	var out set
	for _, n := range c {
		if !seen[n] {
			seen[n] = true
			out = append(out, n)
		}
	}
	return out
}

// build makes an Aho-Corasick DFA over the needles, in one table: its size is states
// times the bytes that appear in a needle, so the rest of the alphabet costs nothing.
func (s *Set) build() {
	for _, n := range s.needles {
		for i := 0; i < len(n.text); i++ {
			s.class[n.text[i]] = 1
		}
	}
	s.classes = 1 // class 0 is every byte in no needle
	for b := range 256 {
		if s.class[b] != 0 {
			s.class[b] = uint8(s.classes)
			s.classes++
		}
	}
	for b := byte('A'); b <= 'Z'; b++ {
		s.class[b] = s.class[lowerASCII(b)]
	}

	// The trie.
	trie := [][]int32{make([]int32, s.classes)}
	outs := [][]int32{nil}
	for num, n := range s.needles {
		at := int32(0)
		for i := 0; i < len(n.text); i++ {
			c := s.class[n.text[i]]
			if trie[at][c] == 0 {
				trie = append(trie, make([]int32, s.classes))
				outs = append(outs, nil)
				trie[at][c] = int32(len(trie) - 1)
			}
			at = trie[at][c]
		}
		outs[at] = append(outs[at], int32(num))
	}

	// Failure links, breadth first, which turn the trie into a DFA.
	fail := make([]int32, len(trie))
	var queue []int32
	for c := int32(0); c < s.classes; c++ {
		if t := trie[0][c]; t != 0 {
			queue = append(queue, t)
		}
	}
	for len(queue) > 0 {
		st := queue[0]
		queue = queue[1:]
		outs[st] = append(outs[st], outs[fail[st]]...)
		for c := int32(0); c < s.classes; c++ {
			t := trie[st][c]
			if t == 0 {
				trie[st][c] = trie[fail[st]][c]
				continue
			}
			fail[t] = trie[fail[st]][c]
			queue = append(queue, t)
		}
	}

	// One flat table, with each entry a row offset, negated when that state has
	// outputs. State 0 has none, so an offset of 0 is never negative.
	s.next = make([]int32, int32(len(trie))*s.classes)
	s.out = outs
	for st, row := range trie {
		for c, t := range row {
			v := t * s.classes
			if len(outs[t]) > 0 {
				v = -v
			}
			s.next[int32(st)*s.classes+int32(c)] = v
		}
	}
}

// longestASCII returns the longest ASCII run of a literal, lowercased. Lowercasing
// is right whether or not the literal folds: the text is folded too, and a needle
// that was case sensitive only gets weaker, never wrong.
func longestASCII(lit []rune) string {
	var best, cur strings.Builder
	flush := func() {
		if cur.Len() > best.Len() {
			best.Reset()
			best.WriteString(cur.String())
		}
		cur.Reset()
	}
	for _, r := range lit {
		if r >= 0x80 {
			flush()
			continue
		}
		cur.WriteByte(lowerASCII(byte(r)))
	}
	flush()
	return best.String()
}

func lowerASCII(b byte) byte {
	if 'A' <= b && b <= 'Z' {
		return b + 'a' - 'A'
	}
	return b
}

// fold turns the two runes that fold to ASCII but don't lowercase to it into their
// ASCII letters. See the package doc. Almost no text holds either, so this is two
// fast searches and a return.
func fold(text string) string {
	if strings.Contains(text, longS) {
		text = strings.ReplaceAll(text, longS, "s")
	}
	if strings.Contains(text, kelvin) {
		text = strings.ReplaceAll(text, kelvin, "k")
	}
	return text
}

// Scan finds which expressions may match text.
func (s *Set) Scan(text string) Hits {
	p := s.bools.Get().(*[]bool)
	seen := *p
	clear(seen)
	// fold only ever compresses — two runes' bytes become one — so a length
	// change is exactly "the text was folded", and the word bounds are not
	// decided on it.
	before := len(text)
	text = fold(text)
	s.walk(text, seen, len(text) != before)
	return Hits{set: s, seen: seen}
}

// ScanBytes is Scan over the bytes of a text. A detector holds a file as bytes
// and runs one filter pass per file, and converting a multi-megabyte head to a
// string for the automaton to read would allocate a copy of it every time.
func (s *Set) ScanBytes(b []byte) Hits {
	p := s.bools.Get().(*[]bool)
	seen := *p
	clear(seen)
	if !bytes.ContainsRune(b, firstRune(longS)) && !bytes.ContainsRune(b, firstRune(kelvin)) {
		s.walkBytes(b, seen, false)
		return Hits{set: s, seen: seen}
	}
	// The two runes that fold to ASCII but do not lowercase to it. Almost no
	// text holds either, so this is two fast searches and a return. The folded
	// text's byte positions no longer match the caller's, so the word bounds
	// are not decided on it.
	s.walkBytes(foldByteFolds(b), seen, true)
	return Hits{set: s, seen: seen}
}

// longS and kelvin are the two runes that fold to ASCII but do not lowercase to
// it. They are written as literals rather than escapes so the fold rules in
// fold, foldByteFolds and ScanBytes read the same way; the test below is what
// proves the bytes really are the runes and not their ASCII look-alikes.
const (
	longS  = "\u017f" // ſ
	kelvin = "\u212a" // K
)

// walk runs the automaton over text, marking every needle whose literal it
// ends at a place its bounds allow.
//
// folded says the two runes that fold to ASCII but are not ASCII word bytes have
// already been replaced, so the byte positions no longer match the text the
// caller's regexp would see: a `\b` beside one of them cannot be decided here,
// and the needle is accepted unbounded rather than wrongly refused.
func (s *Set) walk(text string, seen []bool, folded bool) {
	var (
		next  = s.next
		class = &s.class
		state int32
	)
	for i := 0; i < len(text); i++ {
		state = next[state+int32(class[text[i]])]
		if state < 0 {
			state = -state
			for _, id := range s.out[state/s.classes] {
				if s.occursStr(text, id, i, folded) {
					seen[id] = true
				}
			}
		}
	}
}

// occursStr reports whether the needle ending at end is where its bounds allow.
func (s *Set) occursStr(text string, id int32, end int, folded bool) bool {
	n := s.needles[id]
	if folded || (!n.leftBound && !n.rightBound) {
		return true
	}
	start := end - len(n.text) + 1
	if start < 0 || start >= len(text) {
		return false
	}
	if n.leftBound && start > 0 && isWordByte(text[start-1]) {
		return false
	}
	if n.rightBound && end+1 < len(text) && isWordByte(text[end+1]) {
		return false
	}
	return true
}

// walkBytes is walk over bytes.
func (s *Set) walkBytes(text []byte, seen []bool, folded bool) {
	var (
		next  = s.next
		class = &s.class
		state int32
	)
	for i := 0; i < len(text); i++ {
		state = next[state+int32(class[text[i]])]
		if state < 0 {
			state = -state
			for _, id := range s.out[state/s.classes] {
				if s.occursBytes(text, id, i, folded) {
					seen[id] = true
				}
			}
		}
	}
}

// occursBytes is occursStr over bytes.
func (s *Set) occursBytes(text []byte, id int32, end int, folded bool) bool {
	n := s.needles[id]
	if folded || (!n.leftBound && !n.rightBound) {
		return true
	}
	start := end - len(n.text) + 1
	if start < 0 || start >= len(text) {
		return false
	}
	if n.leftBound && start > 0 && isWordByte(text[start-1]) {
		return false
	}
	if n.rightBound && end+1 < len(text) && isWordByte(text[end+1]) {
		return false
	}
	return true
}

// isWordByte is the ASCII word byte, which is what `\b` in Go's regexp counts.
// A byte that is part of a multi-byte rune is not one, and neither is a plain
// punctuation byte, so checking the single byte beside the needle is the same
// question Go's `\b` asks.
func isWordByte(b byte) bool {
	return b == '_' ||
		'0' <= b && b <= '9' ||
		'a' <= b && b <= 'z' ||
		'A' <= b && b <= 'Z'
}

// firstRune is the single rune of a one-rune string, which is how the fold
// runes are named below.
func firstRune(s string) rune { return []rune(s)[0] }

// foldByteFolds maps the two runes that fold to ASCII but do not lowercase to
// it into their ASCII letters, the way fold does for a string. Everything else
// is passed through untouched: the automaton's class table already folds the
// ASCII upper case onto the lower, and a needle is never built with upper case
// in it.
func foldByteFolds(b []byte) []byte {
	out := make([]byte, 0, len(b))
	for i := 0; i < len(b); i++ {
		switch {
		case b[i] < 0x80:
			out = append(out, b[i])
		case b[i] == 0xc5 && i+1 < len(b) && b[i+1] == 0xbf: // longS
			out = append(out, 's')
			i++
		case b[i] == 0xe2 && i+2 < len(b) && b[i+1] == 0x84 && b[i+2] == 0xaa: // kelvin
			out = append(out, 'k')
			i += 2
		default:
			out = append(out, b[i])
		}
	}
	return out
}
