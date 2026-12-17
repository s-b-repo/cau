package lzma

import (
	"bytes"
	"os"
	"testing"
)

// DecodeOne must report exactly the first stream's length so embedded
// streams (firmware images) can be framed without decoding the tail.
func TestDecodeOneReportsFirstStreamLength(t *testing.T) {
	first, err := os.ReadFile("testdata/text.crc32.xz")
	if err != nil {
		t.Fatal(err)
	}
	second, err := os.ReadFile("testdata/empty.crc32.xz")
	if err != nil {
		t.Fatal(err)
	}
	want, err := Decode(first, 1<<20)
	if err != nil {
		t.Fatal(err)
	}

	blob := append(append(append([]byte{}, first...), second...), []byte("TRAILING")...)
	out, n, err := DecodeOne(blob, 1<<20)
	if err != nil {
		t.Fatal(err)
	}
	if n != len(first) {
		t.Fatalf("consumed = %d, want first stream length %d", n, len(first))
	}
	if !bytes.Equal(out, want) {
		t.Fatal("DecodeOne output differs from Decode of the same stream")
	}

	// Trailing junk after a lone stream is the caller's business.
	out, n, err = DecodeOne(append(append([]byte{}, first...), []byte("JUNK")...), 1<<20)
	if err != nil || n != len(first) || !bytes.Equal(out, want) {
		t.Fatalf("lone stream + junk: n=%d err=%v equal=%v", n, err, bytes.Equal(out, want))
	}

	// Truncated input is an error, not a partial decode.
	if _, _, err := DecodeOne(first[:len(first)/2], 1<<20); err == nil {
		t.Fatal("truncated stream decoded without error")
	}
}
