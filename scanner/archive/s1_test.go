package archive

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

// S1-03: a central directory that under-declares a member's size must not
// hide its real expansion. The member is streamed and counted; bomb
// scoring uses max(declared, actual), and the lie itself is a finding.
func TestLyingZipHeaderInflatesToBomb(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("payload.bin")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := io.Copy(w, io.LimitReader(zeroReader{}, 60<<20)); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	data := buf.Bytes()
	patched := false
	for i := 0; i+46 < len(data); i++ {
		if data[i] == 'P' && data[i+1] == 'K' && data[i+2] == 1 && data[i+3] == 2 {
			nameLen := int(binary.LittleEndian.Uint16(data[i+28:]))
			if string(data[i+46:i+46+nameLen]) == "payload.bin" {
				binary.LittleEndian.PutUint32(data[i+24:], 1024) // declared uncompressed size lies
				patched = true
			}
		}
	}
	if !patched {
		t.Fatal("central directory entry not found")
	}
	r := Analyze(data, Options{})
	if !has(r, "archive.bomb") {
		t.Fatalf("60MiB member declared as 1024 bytes did not trip the bomb finding: %+v parsed %+v", r.Findings, r.Parsed)
	}
	if !has(r, "archive.size-mismatch") {
		t.Fatalf("lying header produced no size-mismatch finding: %+v", r.Findings)
	}
	if r.Parsed == nil || r.Parsed.Uncompressed < bombRatioAbs {
		t.Fatalf("effective uncompressed size not credited from actual inflation: %+v", r.Parsed)
	}
}

// Honest headers produce no mismatch and keep their declared accounting.
func TestHonestZipHeaderNoMismatch(t *testing.T) {
	data := buildZip(t, []zipEntry{{"a.txt", []byte("hello")}, {"b.bin", bytes.Repeat([]byte{7}, 4096)}})
	r := Analyze(data, Options{})
	if has(r, "archive.size-mismatch") {
		t.Fatalf("honest zip flagged as lying: %+v", r.Findings)
	}
	if r.Parsed.Uncompressed != 5+4096 {
		t.Fatalf("uncompressed = %d, want 4101", r.Parsed.Uncompressed)
	}
}

// S1-08: a decoy vbaProject.bin under embeddings/ placed FIRST in the zip
// must not shadow the canonical word/vbaProject.bin Office loads. The
// canonical part is inspected; the decoy is reported as already covered.
// (TestOOXMLTwoVBAProjectsFirstWins pins the canonical-first zip order,
// which still holds under the preference.)
func TestOOXMLCanonicalVBAPreferredOverDecoy(t *testing.T) {
	data := buildZip(t, append(officeDoc("word"),
		zipEntry{"word/embeddings/vbaProject.bin", vbaBenign()},
		zipEntry{"word/vbaProject.bin", vbaMalicious()}))
	r := Analyze(data, Options{})
	if r.Parsed.VBAMember != "word/vbaProject.bin" {
		t.Fatalf("decoy in embeddings shadowed the canonical project: %+v", r.Parsed)
	}
	if !has(r, "archive.ooxml.vba.autoexec") {
		t.Fatalf("canonical (malicious) project was not the one inspected: %+v", r.Findings)
	}
	if !r.Detected() {
		t.Fatalf("canonical malicious project not detected: score %d", r.Score)
	}
}
