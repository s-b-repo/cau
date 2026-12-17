package peeler

import (
	"bytes"
	"os"
	"path/filepath"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// S1-01/S1-15: xz and zstd are real peel layers now. testdata/payload.xz is
// the fakeELF body compressed with python's lzma (FORMAT_XZ, CRC32); zstd
// fixtures are encoded in-test with the vendored klauspost encoder.

func xzPayload(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "payload.xz"))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func zstdOf(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw, err := zstd.NewWriter(&buf)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(data); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func hasChainSig(r Result, sig string) bool {
	for _, c := range r.Chains {
		if c.Signature() == sig {
			return true
		}
	}
	return false
}

func TestXZLayerPeelsToContent(t *testing.T) {
	xz := xzPayload(t)
	// Single xz layer: packaging, depth 1, chain recorded, not opaque.
	r := peelDefault(xz)
	if len(r.Opaque) != 0 {
		t.Fatalf("valid xz reported opaque: %v", r.Opaque)
	}
	if !hasChainSig(r, "xz") && r.MaxDepth != 1 {
		t.Fatalf("single xz layer not recorded: depth %d chains %v", r.MaxDepth, r.Chains)
	}
	// Behind base64 it is a depth-2 chain revealing the ELF payload.
	r = peelDefault(compose(xz, "base64"))
	if r.Outcome != OutcomeRevealedExecutable {
		t.Fatalf("base64>xz outcome = %s, chains %v opaque %v", r.Outcome, r.Chains, r.Opaque)
	}
	if !hasChainSig(r, "base64>xz") {
		t.Fatalf("no base64>xz chain: %v", r.Chains)
	}
	if len(r.Opaque) != 0 {
		t.Fatalf("decoded xz still opaque: %v", r.Opaque)
	}
	// As a zip member it peels like any other member.
	r = peelDefault(zipOf(zipEntry{name: "a.xz", body: xz, stored: true}))
	if !hasChainSig(r, "zip>xz") {
		t.Fatalf("no zip>xz chain: %v opaque %v", r.Chains, r.Opaque)
	}
	if len(r.Opaque) != 0 {
		t.Fatalf("zip member xz reported opaque: %v", r.Opaque)
	}
}

func TestZstdLayerPeelsToContent(t *testing.T) {
	zs := zstdOf(t, fakeELF)
	r := peelDefault(zs)
	if len(r.Opaque) != 0 {
		t.Fatalf("valid zstd reported opaque: %v", r.Opaque)
	}
	if r.MaxDepth != 1 {
		t.Fatalf("single zstd layer depth = %d, chains %v", r.MaxDepth, r.Chains)
	}
	r = peelDefault(compose(zs, "base64"))
	if r.Outcome != OutcomeRevealedExecutable {
		t.Fatalf("base64>zstd outcome = %s, chains %v opaque %v", r.Outcome, r.Chains, r.Opaque)
	}
	if !hasChainSig(r, "base64>zstd") {
		t.Fatalf("no base64>zstd chain: %v", r.Chains)
	}
	r = peelDefault(zipOf(zipEntry{name: "a.zst", body: zs, stored: true}))
	if !hasChainSig(r, "zip>zstd") {
		t.Fatalf("no zip>zstd chain: %v opaque %v", r.Chains, r.Opaque)
	}
}
