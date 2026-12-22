package archive

import (
	"math"
	"testing"
)

func TestCollectorNoteSaturatesSizes(t *testing.T) {
	c := &collector{format: "zip"}
	big := clampSize64(math.MaxUint64)
	c.note("a.bin", big, big, false)
	c.note("b.bin", big, big, false)
	if c.uncompressed != math.MaxInt64 {
		t.Fatalf("uncompressed = %d, want MaxInt64", c.uncompressed)
	}
	if c.compressed != math.MaxInt64 {
		t.Fatalf("compressed = %d, want MaxInt64", c.compressed)
	}
	var r Result
	c.result(&r)
	foundBomb := false
	for _, f := range r.Findings {
		if f.Class == "archive.bomb" {
			foundBomb = true
		}
	}
	if !foundBomb {
		t.Fatalf("expected archive.bomb finding after saturated size accumulation, got %+v", r.Findings)
	}
}

func TestCountZipRecordsRejectsOutOfBoundsOffsets(t *testing.T) {
	data := make([]byte, 64)
	if got := countZipRecords(data, -1); got != 0 {
		t.Fatalf("countZipRecords(-1) = %d, want 0", got)
	}
	if got := countZipRecords(data, len(data)+1); got != 0 {
		t.Fatalf("countZipRecords(len+1) = %d, want 0", got)
	}
	if got := countZipRecords(data, len(data)); got != 0 {
		t.Fatalf("countZipRecords(len) = %d, want 0", got)
	}
}

func TestClampIntSize(t *testing.T) {
	if got := clampIntSize(-5); got != 0 {
		t.Fatalf("clampIntSize(-5) = %d, want 0", got)
	}
	if got := clampIntSize(math.MaxInt64); got != math.MaxInt {
		t.Fatalf("clampIntSize(MaxInt64) = %d, want MaxInt", got)
	}
}
