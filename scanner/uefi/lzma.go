package uefi

import (
	"errors"

	"github.com/s-b-repo/cau/internal/lzma"
)

// A bounded LZMA decoder, for one purpose: opening the LZMA-compressed
// sections firmware images keep their driver volumes in.
//
// Nearly every modern UEFI image stores its main firmware volume inside a
// GUID-defined section compressed with LZMA, so a scanner that cannot
// decompress it inventories a handful of early-boot modules and none of the
// drivers. The decoder is the shared one in cau/internal/lzma (the classic
// ".lzma" container, with its declared dictionary size bounding match
// distances); this file keeps only the package-local error names and the
// lzmaDecode entry point the walker and the tests use. FuzzLZMADecode in
// lzma_test.go drives lzmaDecode, so the wired decoder is the fuzzed one.

var (
	errLZMAHeader    = errors.New("uefi: not an LZMA stream")
	errLZMACorrupt   = errors.New("uefi: corrupt LZMA data")
	errLZMATooLarge  = errors.New("uefi: LZMA output exceeds the size limit")
	errLZMATruncated = errors.New("uefi: LZMA data ends early")
)

// lzmaDecode decompresses an LZMA ".lzma"-container stream, producing at most
// limit bytes. A stream whose header declares more than limit, or whose data
// would produce more, is refused rather than truncated: a partial firmware
// volume is not something to draw conclusions from.
func lzmaDecode(in []byte, limit int) ([]byte, error) {
	out, err := lzma.DecodeAlone(in, limit)
	if err == nil {
		return out, nil
	}
	switch {
	case errors.Is(err, lzma.ErrHeader):
		return nil, errLZMAHeader
	case errors.Is(err, lzma.ErrTooLarge):
		return nil, errLZMATooLarge
	case errors.Is(err, lzma.ErrTruncated):
		return nil, errLZMATruncated
	default:
		return nil, errLZMACorrupt
	}
}
