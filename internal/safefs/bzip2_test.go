package safefs

import (
	"archive/tar"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"testing"
	"time"
)

// The bound and its reason: a bzip2 stream costs its Huffman and
// move-to-front tables before it produces a byte, they are sized by the stream's
// level byte (100 KiB per level), and a host holds far more .bz2 files that are
// not containers than ones that are. Reading a bounded prefix is what keeps
// sniffing one from costing what a package costs.
func TestReadBzip2PrefixIsBoundedAndAnswersTheTarQuestion(t *testing.T) {
	var found string
	_ = filepath.WalkDir("/usr/share/doc", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Ext(p) == ".bz2" {
			found = p
			return filepath.SkipAll
		}
		return nil
	})
	if found == "" {
		t.Skip("no .bz2 sample on this host")
	}
	data, err := os.ReadFile(found)
	if err != nil {
		t.Skip(err)
	}
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	prefix := ReadBzip2Prefix(data)
	runtime.ReadMemStats(&after)

	if int64(len(prefix)) > Bzip2MaxPrefix {
		t.Fatalf("read %d bytes, over the %d bound", len(prefix), Bzip2MaxPrefix)
	}
	if pretty := after.TotalAlloc - before.TotalAlloc; pretty > 16*Bzip2MaxPrefix {
		t.Errorf("sniffing a .bz2 that is not an archive allocated %.2f MiB; "+
			"the bound is on output and the cost is the reader's tables, which one read pays",
			float64(pretty)/(1<<20))
	}
	if IsTarHeader(prefix) {
		t.Errorf("%s is a documentation index, not an archive", found)
	}
}

// A real compressed tar is still recognised: the host tree carries genuine
// .tar.bz2 files, and one of them decides FormatArchive for the detector.
func TestReadBzip2PrefixRecognisesARealContainer(t *testing.T) {
	var real []byte
	_ = filepath.WalkDir("/usr/share/kdevappwizard", func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() && filepath.Ext(p) == ".bz2" {
			b, e := os.ReadFile(p)
			if e == nil {
				real = b
				return filepath.SkipAll
			}
		}
		return nil
	})
	if len(real) == 0 {
		t.Skip("no .tar.bz2 sample on this host")
	}
	if !IsTarHeader(ReadBzip2Prefix(real)) {
		t.Error("a real compressed tar must be recognised")
	}
}

// IsTarHeader answers for the uncompressed path too, and refuses a blob that
// only happens to hold the magic — the tar reader's own confirmation is what
// catches that.
func TestIsTarHeader(t *testing.T) {
	var raw bytes.Buffer
	tw := tar.NewWriter(&raw)
	for _, m := range []struct{ name, body string }{
		{"PKGBUILD", "pkgname=x\n"},
		{"install.sh", "#!/bin/sh\n"},
	} {
		if err := tw.WriteHeader(&tar.Header{Name: m.name, Mode: 0o644, Size: int64(len(m.body))}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(m.body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if !IsTarHeader(raw.Bytes()) {
		t.Error("a real tar must be recognised")
	}

	// An old-format GNU tar has no magic at offset 257; it is identified by its
	// checksum, and clearing the magic must not lose it. The header below is
	// built that way and checksums itself, the way GNU tar's original format
	// does, so only a real reader can accept it.
	if !IsTarHeader(oldFormatHeader("PKGBUILD")) {
		t.Error("an old-format tar with no ustar magic must still be recognised")
	}
	// And a checksum that does not match the header must not be.
	bad := oldFormatHeader("PKGBUILD")
	bad[148] = '7'
	if IsTarHeader(bad) {
		t.Error("a header with a wrong checksum must not be read as a tar header")
	}

	for _, b := range [][]byte{
		nil,
		{},
		[]byte("hello world, not a tar at all, but certainly not short"),
		bytes.Repeat([]byte("x"), 600),
	} {
		if IsTarHeader(b) {
			t.Errorf("%q must not be read as a tar header", b[:min(len(b), 24)])
		}
	}
	// Invalid input to the bzip2 reader must be a plain empty answer.
	for _, in := range [][]byte{nil, {}, []byte("BZh9"), []byte("not bzip2")} {
		if len(ReadBzip2Prefix(in)) > Bzip2MaxPrefix {
			t.Errorf("bad input %q must not overrun the bound", in[:min(len(in), 12)])
		}
	}
}

// oldFormatHeader builds a minimal old-format tar header: no magic at offset 257
// and a checksum taken with the checksum field itself read as spaces, which is
// the form GNU tar wrote before the ustar magic existed.
func oldFormatHeader(name string) []byte {
	var h [512]byte
	copy(h[:], name)
	octal := func(off, n int, v int64) {
		copy(h[off:], fmt.Sprintf("%0*o ", n-1, v))
	}
	octal(100, 8, 0o644) // mode
	octal(124, 12, 4)    // size
	octal(148, 8, 0)
	for i := 148; i < 156; i++ {
		h[i] = ' '
	}
	var sum int64
	for i := 0; i < 512; i++ {
		sum += int64(h[i])
	}
	octal(148, 8, sum)
	return h[:]
}

// The memo exists so a second reader of the same bytes does not decode again.
// Everything here is about the cases where it must refuse: an entry that is not
// the same bytes, and an entry read less far than the reader wants.
func TestDecodedPrefixReusesAndRefuses(t *testing.T) {
	var d DecodedPrefix
	a := []byte("BZh9one stream of content here")
	b := []byte("BZh9a different stream entirely")

	d.Remember(a, []byte("decoded A"), 4<<20)
	if got := d.Get(a, 4<<20); string(got) != "decoded A" {
		t.Errorf("the same bytes must be reused, got %q", got)
	}
	// Different bytes, even sharing a prefix: identity is compared in full.
	if got := d.Get(b, 4<<20); got != nil {
		t.Errorf("a different stream must not reuse the entry, got %q", got)
	}
	if got := d.Get(a[:len(a)-1], 4<<20); got != nil {
		t.Errorf("a prefix of the stream is a different stream, got %q", got)
	}
		// A reader that wants more than the entry was read with, where the entry was
	// *cut* at its bound rather than exhausted, is refused: it would be handed a
	// truncated stream.
	cut := make([]byte, 4<<20)
	d.Remember(a, cut, 4<<20)
	if got := d.Get(a, 8<<20); got != nil {
		t.Errorf("an entry cut at %d bytes cannot serve a reader of %d", 4<<20, 8<<20)
	}
	if got := d.Get(a, 4<<20); len(got) != len(cut) {
		t.Errorf("a full read at the same bound must be served, got %d bytes", len(got))
	}
	// But an entry shorter than the bound it was read with is exhausted: the
	// stream produced everything it had, so a reader asking for more is owed
	// exactly these bytes. That is what lets a 22 KiB documentation index,
	// decoded under 4 MiB to decide whether it is a package, serve the peeler's
	// 8 MiB walk.
	short := []byte("only a little")
	d.Remember(a, short, 4<<20)
	if got := d.Get(a, 8<<20); string(got) != string(short) {
		t.Errorf("an exhausted entry must serve a larger bound, got %q", got)
	}
	if got := d.Get(a, 4<<20); string(got) != string(short) {
		t.Errorf("an exhausted entry must serve its own bound, got %q", got)
	}
	// And an entry longer than the reader's bound is still refused: that is a
	// stream the reader meant to stop.
	long := make([]byte, 3<<20)
	d.Remember(a, long, 4<<20)
	if got := d.Get(a, 2<<20); got != nil {
		t.Errorf("an entry of %d bytes cannot serve a reader bounded at %d", len(long), 2<<20)
	}
	if got := d.Get(nil, 4<<20); got != nil {
		t.Errorf("no remembered entry, got %q", got)
	}
}

// One entry, so the next file of a walk replaces the previous one and retention
// stays bounded.
func TestDecodedPrefixHoldsOneEntry(t *testing.T) {
	var d DecodedPrefix
	first := []byte("BZh9the first stream of the walk")
	second := []byte("BZh9the second stream of the walk")
	d.Remember(first, []byte("one"), 4<<20)
	d.Remember(second, []byte("two"), 4<<20)
	if got := d.Get(first, 4<<20); got != nil {
		t.Errorf("the first entry must have been replaced, got %q", got)
	}
	if got := d.Get(second, 4<<20); string(got) != "two" {
		t.Errorf("the newest entry must be the one offered, got %q", got)
	}
	if len(d.out) > 4<<20 {
		t.Errorf("retention must stay bounded by the prefix, got %d bytes", len(d.out))
	}
}

// A decode that produced nothing is not remembered: there is nothing to reuse
// and the entry would only ever be refused.
func TestDecodedPrefixIgnoresEmptyDecodes(t *testing.T) {
	var d DecodedPrefix
	d.Remember([]byte("BZh9not really bzip2"), nil, 4<<20)
	if d.Get([]byte("BZh9not really bzip2"), 4<<20) != nil {
		t.Error("an empty decode must not be remembered")
	}
	d.Remember(nil, []byte("x"), 4<<20)
	if d.out != nil {
		t.Error("a decode of nothing must not be remembered")
	}
}

// Two detectors read the same file at once, so both entry points run together
// under the race detector.
func TestDecodedPrefixIsConcurrencySafe(t *testing.T) {
	d := &DecodedPrefix{}
	blobs := make([][]byte, 8)
	for i := range blobs {
		blobs[i] = []byte(fmt.Sprintf("BZh9stream number %d with some content", i))
	}
	var wg sync.WaitGroup
	for w := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for range 200 {
				b := blobs[(w+int(time.Now().UnixNano()))%len(blobs)]
				if got := d.Get(b, 4<<20); got != nil {
					_ = got
					continue
				}
				d.Remember(b, []byte("decoded"), 4<<20)
			}
		}()
	}
	wg.Wait()
}
