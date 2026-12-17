package lzma

import (
	"path/filepath"
	"testing"
)

// Fuzz targets for every exported decoder. The invariant is the package
// contract: never panic, never produce more than the limit, and an error
// never comes with partial output. Seeds are the reference fixtures, so a
// plain `go test` run also executes each seed corpus entry once.

// FuzzDecodeXZ drives the .xz container decoder.
func FuzzDecodeXZ(f *testing.F) {
	for path := range fixtures(f, "xz", 1) {
		f.Add(fixture(f, filepath.Base(path)))
	}
	f.Add([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		const limit = 1 << 16
		out, err := Decode(data, limit)
		if err == nil && len(out) > limit {
			t.Fatalf("decoded %d bytes past the %d-byte limit", len(out), limit)
		}
		if err != nil && out != nil {
			t.Fatalf("an error must not come with partial output (%d bytes)", len(out))
		}
	})
}

// FuzzDecodeReport drives DecodeReport, including its Report bookkeeping.
func FuzzDecodeReport(f *testing.F) {
	for path := range fixtures(f, "xz", 1) {
		f.Add(fixture(f, filepath.Base(path)))
	}
	f.Add([]byte{0xfd, '7', 'z', 'X', 'Z', 0x00, 0, 1})
	f.Fuzz(func(t *testing.T, data []byte) {
		const limit = 1 << 16
		out, rep, err := DecodeReport(data, limit)
		if err == nil && len(out) > limit {
			t.Fatalf("decoded %d bytes past the %d-byte limit", len(out), limit)
		}
		if err != nil && out != nil {
			t.Fatalf("an error must not come with partial output (%d bytes)", len(out))
		}
		if err == nil && (rep.Streams < 0 || rep.Blocks < 0 || rep.Unverified < 0) {
			t.Fatalf("implausible report %+v", rep)
		}
	})
}

// FuzzDecodeAlone drives the classic ".lzma" container decoder.
func FuzzDecodeAlone(f *testing.F) {
	for path := range fixtures(f, "lzma", 1) {
		f.Add(fixture(f, filepath.Base(path)))
	}
	f.Add([]byte{0x5d, 0, 0, 0x80, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		const limit = 1 << 16
		out, err := DecodeAlone(data, limit)
		if err == nil && len(out) > limit {
			t.Fatalf("decoded %d bytes past the %d-byte limit", len(out), limit)
		}
		if err != nil && out != nil {
			t.Fatalf("an error must not come with partial output (%d bytes)", len(out))
		}
	})
}

// FuzzDecodeLZMA2 drives the raw LZMA2 decoder under a couple of dictionary
// sizes, including the minimum, so distance checks at the bound are hit.
func FuzzDecodeLZMA2(f *testing.F) {
	for path := range fixtures(f, "lzma2", 1) {
		f.Add(fixture(f, filepath.Base(path)))
	}
	f.Add([]byte{0x01, 0, 4, 'h', 'e', 'l', 'l', 'o', 0x00})
	f.Add([]byte{})
	f.Fuzz(func(t *testing.T, data []byte) {
		const limit = 1 << 16
		for _, dictSize := range []uint32{4096, 1 << 20} {
			out, err := DecodeLZMA2(data, dictSize, limit)
			if err == nil && len(out) > limit {
				t.Fatalf("decoded %d bytes past the %d-byte limit", len(out), limit)
			}
			if err != nil && out != nil {
				t.Fatalf("an error must not come with partial output (%d bytes)", len(out))
			}
		}
	})
}
