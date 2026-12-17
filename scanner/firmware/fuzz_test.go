package firmware

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"testing"
)

// FuzzAnalyze drives the container walk (magic scan, gzip/zip/tar
// extraction under the shared budget, zip pre-count) with mutated image
// bytes. The invariant: never panic, always a non-nil Image, every
// extracted member's Size matches its Data, and the extracted total never
// exceeds the total budget.
func FuzzAnalyze(f *testing.F) {
	var gzBuf bytes.Buffer
	gw := gzip.NewWriter(&gzBuf)
	_, _ = gw.Write([]byte("firmware payload bytes"))
	_ = gw.Close()
	gzipMember := append([]byte("HEADER PAD"), gzBuf.Bytes()...)

	var zipBuf bytes.Buffer
	zw := zip.NewWriter(&zipBuf)
	if w, err := zw.Create("bin/loader"); err == nil {
		_, _ = w.Write([]byte("ELF-ish bytes"))
	}
	_ = zw.Close()
	zipMember := append([]byte("HEADER"), zipBuf.Bytes()...)

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	body := []byte("init script")
	_ = tw.WriteHeader(&tar.Header{Name: "etc/init.d/thing", Mode: 0o755, Size: int64(len(body)), Typeflag: tar.TypeReg})
	_, _ = tw.Write(body)
	_ = tw.Close()
	tarMember := append([]byte("PADDING"), tarBuf.Bytes()...)

	seeds := [][]byte{
		{}, []byte("not firmware at all"),
		gzipMember, zipMember, tarMember,
		append(gzipMember, zipMember...),
		append([]byte("hsqs"), make([]byte, 64)...),
		gzipMember[:len(gzipMember)/2],
		zipMember[:len(zipMember)-10],
	}
	for _, s := range seeds {
		f.Add(s)
	}

	f.Fuzz(func(t *testing.T, data []byte) {
		limits := DefaultLimits()
		img := Analyze(data, "fuzz.bin", limits)
		if img == nil {
			t.Fatal("Analyze returned nil")
		}
		if len(img.Containers) > limits.MaxContainers {
			t.Fatalf("%d containers over the %d cap", len(img.Containers), limits.MaxContainers)
		}
		var total int64
		for _, m := range img.Members {
			if m.Size != int64(len(m.Data)) {
				t.Fatalf("member %q size %d != data %d bytes", m.Path, m.Size, len(m.Data))
			}
			if m.Size > limits.MaxMemberBytes {
				t.Fatalf("member %q of %d bytes over the member budget", m.Path, m.Size)
			}
			total += m.Size
		}
		if total > limits.MaxTotalBytes {
			t.Fatalf("extracted %d bytes over the %d total budget", total, limits.MaxTotalBytes)
		}
		if len(img.Members) > limits.MaxMembers {
			t.Fatalf("%d members over the %d cap", len(img.Members), limits.MaxMembers)
		}
	})
}
