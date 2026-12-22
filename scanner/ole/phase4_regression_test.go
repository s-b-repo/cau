package ole

import (
	"math"
	"testing"
)

func TestSectorOffsetAndMiniBoundsSafe(t *testing.T) {
	f := &cfbFile{
		data:         make([]byte, 1024),
		sectorSize:   512,
		miniSectorSz: 64,
		miniStream:   make([]byte, 128),
		miniFat:      []uint32{endOfChain},
	}
	if _, ok := f.sectorOffset(maxRegSect - 1); ok {
		t.Fatal("expected out-of-range sectorOffset to fail")
	}
	if _, ok := f.sectorOffset(0x7FFFFFFE); ok {
		t.Fatal("expected huge sectorOffset to fail without overflow")
	}
	if got := f.readMini(0x7FFFFFFF, 64); len(got) != 0 {
		t.Fatalf("expected empty readMini on huge start sector, got %d bytes", len(got))
	}
}

func TestReadUint32ChainAndReadRegularCapPrealloc(t *testing.T) {
	f := &cfbFile{
		data:       make([]byte, 1024),
		sectorSize: 512,
		fat:        []uint32{1, endOfChain},
	}
	if got := f.readUint32Chain(0); len(got) != 128 {
		t.Fatalf("readUint32Chain returned %d entries, want 128", len(got))
	}
	if got := f.readRegular(0, math.MaxUint64); len(got) != 512 {
		t.Fatalf("readRegular returned %d bytes, want 512", len(got))
	}
}
