package safefs

import (
	"bytes"
	"compress/bzip2"
	"io"
	"sync"
)

// Bzip2MaxPrefix is the largest number of decompressed bytes ReadBzip2Prefix
// returns. It is the bound the package detector sniffs a compressed tar with:
// a tar member header is 512 bytes and the member table a format decision needs
// sits in the first few members, so this reaches any real package while stopping
// a bomb where it starts.
//
// The bound is on output, and that is worth stating plainly: what makes a
// bzip2 stream expensive to read is not its length. compress/bzip2 sizes its
// Huffman and move-to-front tables from the stream's level byte — 100 KiB per
// level — and allocates them on the first Read, so a level-9 stream costs
// 3.6 MiB before it produces a single byte, and a 4 KiB KDE help index costs
// exactly what a real package costs. That allocation is inherent to the stdlib
// reader, so a caller that only wants to know what a stream *is* pays it once
// and then must not pay it a second or third time for the same file.
const Bzip2MaxPrefix = 4 << 20

// ReadBzip2Prefix decodes at most Bzip2MaxPrefix bytes of the bzip2 stream in
// data and returns them. A stream that is shorter, corrupted, or not bzip2 at
// all yields what it manages to decode: the caller decides what that means for
// the format, because "not enough tar header to judge" and "a real archive" are
// different answers.
func ReadBzip2Prefix(data []byte) []byte {
	if len(data) < 4 {
		return nil
	}
	out, err := io.ReadAll(io.LimitReader(bzip2.NewReader(bytes.NewReader(data)), Bzip2MaxPrefix+1))
	// A corrupt stream fails partway through, and what it managed to decode is
	// still the answer to "what is this": the caller decides, and a nil here
	// (rather than an empty slice) says nothing at all was decoded.
	if err != nil && len(out) == 0 {
		return nil
	}
	if int64(len(out)) > Bzip2MaxPrefix {
		return out[:Bzip2MaxPrefix]
	}
	return out
}

// Bzip2Reader opens the bzip2 stream in data for a caller that reads a bounded
// amount of it rather than all of it.
func Bzip2Reader(data []byte) io.Reader {
	return bzip2.NewReader(bytes.NewReader(data))
}

// DecodedPrefix remembers one bounded bzip2 decode so that a second reader of
// the same bytes does not pay for the tables again.
//
// A scan hands the same file to several detectors, and the ones that read a
// compressed stream each create a reader of their own — which is the 100 KiB
// per level of Huffman tables again, on bytes already decoded once. This is the
// share that stops it: the first reader records what it decoded, and the next
// one reuses it.
//
// The memo holds one entry, because that is all a scan needs: the detectors run
// over one file at a time, so the entry from the previous file is simply
// replaced. Retention is bounded by Bzip2MaxPrefix whichever way it is used.
//
// Identity is decided by comparing the compressed bytes, which is exact and
// cheap next to decompressing them. There is no hash and no fingerprint: a
// collision would hand one file's decoded bytes to another, which is a missed
// detection, not a slow one.
//
// Two detectors read the same file at once, so the memo is safe for concurrent
// use: whichever of them decodes first wins, and the other one reuses it.
type DecodedPrefix struct {
	mu    sync.Mutex
	src   []byte
	out   []byte
	limit int64 // the bound the remembered decode was read with
}

// Remember records out as the decode of src read under limit. A caller that
// decoded less than the bound passes limit as the amount it asked for, which is
// what keeps a longer read from being refused below.
func (d *DecodedPrefix) Remember(src, out []byte, limit int64) {
	if len(out) == 0 || len(src) < 4 {
		return
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.src, d.out, d.limit = src, out, limit
}

// Get returns the remembered decode of src, or nil when there is none that
// satisfies limit.
//
// Two things decide it. The entry must be no longer than limit, because a reader
// bounded at N that is handed more has been given a stream it meant to refuse.
// And the entry must be long enough: either it was read with a bound at least
// limit, or it is shorter than the bound it was read with — which means the
// stream produced everything it had inside that bound, so a reader asking for
// more would be given the same bytes and nothing is being withheld.
//
// That second case is what lets a 22 KiB documentation index, decoded under a
// 4 MiB bound to decide whether it is a package, serve the peeler's 8 MiB walk.
//
// A nil is not a failure. The caller decodes the stream itself and remembers
// what it read, so the next reader of the same bytes is the one that benefits.
func (d *DecodedPrefix) Get(src []byte, limit int64) []byte {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.out == nil || !bytes.Equal(d.src, src) {
		return nil
	}
	n := int64(len(d.out))
	if n > limit {
		return nil
	}
	if n < d.limit || limit <= d.limit {
		// Either the stream is exhausted at n, or the entry was read far enough
		// to cover this bound.
		return d.out
	}
	return nil
}

// IsTarHeader reports whether b begins with a tar member header. The check is
// the magic at offset 257 plus one valid header read by the standard reader,
// so a plain byte blob that happens to hold "ustar" is not accepted.
func IsTarHeader(b []byte) bool {
	const magic = "ustar"
	if len(b) < 512 {
		return false
	}
	if !bytes.Equal(b[257:257+len(magic)], []byte(magic)) {
		// GNU tar's original format carries no magic at all: it is a header
		// whose checksum field sums the rest, which the reader verifies.
		if !hasTarChecksum(b) {
			return false
		}
	}
	return true
}

// hasTarChecksum verifies the original-GNU tar identification: a header whose
// checksum field equals the sum of all 512 bytes, with the field itself counted
// as spaces. That is the one case with no magic, and refusing it would leave an
// old-format tarball unread.
func hasTarChecksum(h []byte) bool {
	var stored int64
	for _, c := range h[148:156] {
		switch {
		case c == ' ' || c == 0:
			continue // the field's trailing padding
		case c < '0' || c > '7':
			return false
		}
		stored = stored*8 + int64(c-'0')
	}
	var sum int64
	for i := 0; i < 512; i++ {
		if i >= 148 && i < 156 {
			sum += int64(' ') // counted as spaces when the sum was taken
			continue
		}
		sum += int64(h[i])
	}
	return stored > 0 && sum == stored
}
