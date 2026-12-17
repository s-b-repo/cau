package linuxpkg

import (
	"archive/zip"
	"bytes"
	"compress/gzip"
	"os"
	"testing"

	"github.com/klauspost/compress/zstd"
)

// FuzzAnalyze drives the package parsers (ar, RPM headers, tar, compressed
// members) from their magics. The input is a package an attacker built, so the
// invariant is the same as every other format's: no panic, whatever the bytes.
//
// Seeds cover every compressed-tar codec the detector now opens — gzip,
// bzip2, xz and zstd tars, a docker tar and a zip — generated
// programmatically here so mutations start from valid streams of each shape.
func FuzzAnalyze(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("!<arch>\ndebian-binary   0           0     0     100644  4         `\n2.0\n"))
	f.Add([]byte("!<arch>\ncontrol.tar.gz  0           0     0     100644  9999999999`\n"))
	f.Add(append([]byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0}, make([]byte, 200)...))
	f.Add(append(append(make([]byte, 96), 0x8e, 0xad, 0xe8, 1), make([]byte, 64)...))
	f.Add([]byte("#!/bin/sh\npkgname=x\nsource=(http://x)\n"))

	archTar := buildTar(map[string]string{
		".PKGINFO":    "pkgname = x\n",
		".INSTALL":    "post_install() { :; }\n",
		"usr/bin/app": "binary-ish",
	})
	var gz bytes.Buffer
	gzw := gzip.NewWriter(&gz)
	_, _ = gzw.Write(archTar)
	_ = gzw.Close()
	f.Add(gz.Bytes())

	// xz via the stored-chunk encoder in s1_test.go; zstd via klauspost.
	f.Add(xzStore(archTar))
	var zs bytes.Buffer
	zw, err := zstd.NewWriter(&zs)
	if err == nil {
		_, _ = zw.Write(archTar)
		_ = zw.Close()
		f.Add(zs.Bytes())
	}
	if bz, err := os.ReadFile("testdata/arch-big.tar.bz2"); err == nil {
		f.Add(bz)
	}

	dockerTar := buildTar(map[string]string{
		"manifest.json": `[{"Config":"cfg.json","Layers":["l/layer.tar"]}]`,
		"cfg.json":      `{"config":{},"history":[{"created_by":"/bin/sh -c echo ok"}]}`,
	})
	f.Add(dockerTar)

	var zipBuf bytes.Buffer
	zipw := zip.NewWriter(&zipBuf)
	if w, err := zipw.Create("install.sh"); err == nil {
		_, _ = w.Write([]byte("#!/bin/sh\necho hi\n"))
	}
	_ = zipw.Close()
	f.Add(zipBuf.Bytes())

	f.Fuzz(func(t *testing.T, data []byte) {
		Analyze(data, Options{})
	})
}
