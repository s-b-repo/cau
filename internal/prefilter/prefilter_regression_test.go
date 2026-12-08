package prefilter

import (
	"regexp"
	"testing"
)

// Regression test for smallCharClassAlt + noRightBound:
// A repeated character class like -[rRf]+ expands to prefix alternatives ("-r",
// "-f") without a valid right word boundary, so inputs like "zfs destroy -ff"
// must never be rejected by a false trailing word-boundary check.
func TestSmallCharClassNoRightBoundRegression(t *testing.T) {
	pat := `(?i)\bzfs\b[^\n]{0,80}\bdestroy\s+-[rRf]+\b`
	re := regexp.MustCompile(pat)
	c := New([]string{pat})
	if c == nil {
		t.Fatal("New returned nil")
	}

	for _, sample := range []string{
		"zfs destroy -r pool/data",
		"zfs destroy -f pool/data",
		"zfs destroy -ff pool/data",
		"ZFS destroy -rf pool/data",
		"prefix\nzfs destroy -ff pool/data\nsuffix",
	} {
		if !re.MatchString(sample) {
			t.Fatalf("regex failed to match %q", sample)
		}
		h := c.Scan(sample)
		if !h.May(0) {
			h.Release()
			t.Errorf("prefilter falsely rejected %q", sample)
			continue
		}
		start, end, ok := h.Span(0, sample)
		h.Release()
		if !ok || !re.MatchString(sample[start:end]) {
			t.Errorf("Span(%d,%d,ok=%v)=%q dropped match for %q", start, end, ok, sample[start:end], sample)
		}
	}

	// Verify dirty-list pool reuse resets prior hits across consecutive Scan/Release cycles.
	h1 := c.Scan("zfs destroy -ff pool/data")
	if !h1.May(0) {
		h1.Release()
		t.Fatal("first scan should match")
	}
	h1.Release()
	h2 := c.Scan("ordinary benign line with no matches")
	defer h2.Release()
	if h2.May(0) {
		t.Fatal("pooled hitBuf leaked stale hit after Release")
	}
}
