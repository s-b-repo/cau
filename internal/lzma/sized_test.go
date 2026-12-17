package lzma

import (
	"bytes"
	"testing"
)

// TestSizedBlockHeaderDecodes is the regression test this file used to hold
// as a debug print: a block header rebuilt by withSizes (both compressed and
// uncompressed sizes declared, flags 0xC0) must decode to the fixture's raw
// bytes, with the report describing one stream and one block.
func TestSizedBlockHeaderDecodes(t *testing.T) {
	stream := fixture(t, "text.crc32.xz")
	want := fixture(t, "text.raw")
	sized := withSizes(t, stream, 3, uint64(len(want)))
	got, rep, err := DecodeReport(sized, 1<<20)
	if err != nil {
		t.Fatalf("DecodeReport(sized): %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("decoded %d bytes, want %d", len(got), len(want))
	}
	if rep.Streams != 1 || rep.Blocks != 1 {
		t.Fatalf("report = %+v, want one stream and one block", rep)
	}
}
