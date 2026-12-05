package prefilter

import (
	"math/rand"
	"runtime"
	"strings"
	"testing"

	"github.com/s-b-repo/cau/internal/prefilter/prefiltertest"
)

// ScanBytes must agree with Scan, byte for byte and needle for needle, on any
// text. They share the automaton and the fold rules, and a detector that holds
// a file as bytes must not get a different answer from one that holds it as a
// string.
func TestScanBytesAgreesWithScan(t *testing.T) {
	s := New(hostile)
	r := rand.New(rand.NewSource(7))
	texts := []string{
		"",
		"nothing of interest in this text at all\n",
		"the system of /dev/tcp/ and ſ and K",
		"a system of /dev/tcp/ foobaz",
		"ſystem SYſTEM Kstack aſK SYSTEM SyStEm",
		"\xff\xfesystem\xff",
		"\xc5system",
		"hello, world — with a zero-width\u200bcharacter and a ſ and a K",
	}
	for range 3000 {
		texts = append(texts, "prefix "+prefiltertest.Sample(hostile[r.Intn(len(hostile))], r)+" suffix")
	}
	for _, text := range texts {
		want := s.Scan(text)
		got := s.ScanBytes([]byte(text))
		for i := range hostile {
			if got.May(i) != want.May(i) {
				t.Fatalf("ScanBytes disagrees with Scan on %q for %q: got %v want %v",
					text, hostile[i], got.May(i), want.May(i))
			}
		}
		want.Release()
		got.Release()
	}
}

// The two runes that fold to ASCII but do not lowercase to it are the whole
// reason the two entry points exist, so they get their own case.
func TestScanBytesFoldsTheSameRunes(t *testing.T) {
	s := New([]string{`(?i)system`, `(?i)kstack`})
	for _, text := range []string{"ſystem", "SYſTEM", "Kstack", "aſK", "SYSTEM", "SyStEm"} {
		if got, want := s.ScanBytes([]byte(text)), s.Scan(text); got.May(0) != want.May(0) || got.May(1) != want.May(1) {
			t.Fatalf("fold disagreement on %q: %v/%v vs %v/%v",
				text, got.May(0), got.May(1), want.May(0), want.May(1))
		}
	}
	// The runes that matter must actually be folded, or the fold is a no-op.
	if !s.ScanBytes([]byte("ſystem")).May(0) {
		t.Error("U+017F must fold to s for the needle \"system\"")
	}
	if !s.ScanBytes([]byte("Kstack")).May(1) {
		t.Error("U+212A must fold to k for the needle \"kstack\"")
	}
}

// A multi-megabyte head is what a detector hands the filter, and the point of
// the bytes entry point is not to copy it: the string entry point would allocate
// a copy of that head on every file of the scan.
func TestScanBytesDoesNotCopy(t *testing.T) {
	s := New([]string{`(?i)needle`})
	big := strings.Repeat("a line of ordinary text with nothing in it\n", 60000)
	b := []byte(big)
	if len(b) < 1<<20 {
		t.Fatalf("the head is only %d bytes; the case is a multi-megabyte one", len(b))
	}
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range 50 {
		h := s.ScanBytes(b)
		h.Release()
	}
	runtime.ReadMemStats(&after)
	// TotalAlloc counts every byte the allocator hands out, so a copy of the
	// head would show up as fifty times its size.
	if got := after.TotalAlloc - before.TotalAlloc; got > uint64(len(b)) {
		t.Errorf("ScanBytes over a %d-byte head allocated %d bytes across 50 calls; "+
			"the bytes entry point exists so a detector does not copy its head every file",
			len(b), got)
	}
	// And the string entry point does copy it, which is the comparison the
	// bytes one is worth.
	runtime.ReadMemStats(&before)
	for range 50 {
		h := s.Scan(string(b))
		h.Release()
	}
	runtime.ReadMemStats(&after)
	if got := after.TotalAlloc - before.TotalAlloc; got <= uint64(len(b)) {
		t.Logf("note: the string entry point allocated only %d bytes for a %d-byte head; "+
			"the comparison this test documents no longer holds", got, len(b))
	}
}

// The fold runes are named as constants and their byte forms are what
// foldByteFolds switches on. If a literal in the source is ever normalised to
// its ASCII look-alike, the fast path would fire on every file and the fold
// would silently stop happening — which no behavioural test on its own would
// distinguish from "the text had no such rune".
func TestFoldRunesAreTheRealRunes(t *testing.T) {
	if len(longS) != 2 || longS[0] != 0xc5 || longS[1] != 0xbf {
		t.Fatalf("longS %q is not U+017F (c5 bf)", longS)
	}
	if len(kelvin) != 3 || kelvin[0] != 0xe2 || kelvin[1] != 0x84 || kelvin[2] != 0xaa {
		t.Fatalf("kelvin %q is not U+212A (e2 84 aa)", kelvin)
	}
	if strings.ContainsAny(longS, "kK") || strings.ContainsAny(kelvin, "kK") {
		t.Fatal("a fold rune must not be an ASCII k or K, or the fast path fires on every file")
	}
}
